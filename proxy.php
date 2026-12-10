<?php
// proxy.php — Reverse proxy engineered to keep navigation, redirects, and API calls inside the iframe

$allowedTargets = [
    'ehr'      => 'https://biachri.ohumhealthcare.com',
    'feedback' => 'https://basavatarakam.medblaze.com',
];

// Debug log: set to false once everything works
const PROXY_DEBUG = true;
function proxy_log(string $line): void
{
    if (PROXY_DEBUG) {
        @file_put_contents(__DIR__ . '/proxy_log.txt', date('H:i:s') . ' ' . $line . "\n", FILE_APPEND);
    }
}

$requestUriPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$scriptName     = $_SERVER['SCRIPT_NAME'] ?? '/proxy.php';

// Resolve active target ('ehr' or 'feedback')
// Order: explicit ?target=, then the page that made the request (Referer), then the shared cookie
$targetKey = $_GET['target'] ?? '';
if ($targetKey === '' && !empty($_SERVER['HTTP_REFERER'])) {
    $refQuery = parse_url($_SERVER['HTTP_REFERER'], PHP_URL_QUERY);
    if ($refQuery) {
        parse_str($refQuery, $refParams);
        if (!empty($refParams['target']) && isset($allowedTargets[$refParams['target']])) {
            $targetKey = $refParams['target'];
        }
    }
}
if ($targetKey === '' && !empty($_COOKIE['kiosk_proxy_target'])) {
    $targetKey = $_COOKIE['kiosk_proxy_target'];
}
if ($targetKey === '') {
    $targetKey = 'ehr';
}

if (!isset($allowedTargets[$targetKey])) {
    http_response_code(400);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Invalid or missing target.';
    exit;
}

setcookie('kiosk_proxy_target', $targetKey, [
    'path'     => '/',
    'samesite' => 'Lax',
]);

// Determine upstream path
if (rtrim($requestUriPath, '/') === rtrim($scriptName, '/') || basename($requestUriPath) === 'proxy.php') {
    $path = $_GET['path'] ?? '/';
} else {
    $path = $requestUriPath;
}

if ($path === '' || $path[0] !== '/') {
    $path = '/' . ltrim($path, '/');
}

// Preserve original query string (excluding proxy's own target/path keys)
$queryParams = $_GET;
unset($queryParams['target'], $queryParams['path']);

$baseOrigin  = $allowedTargets[$targetKey];
$upstreamUrl = $baseOrigin . $path;
if (!empty($queryParams)) {
    $separator = (strpos($upstreamUrl, '?') === false) ? '?' : '&';
    $upstreamUrl .= $separator . http_build_query($queryParams);
}

$ch = curl_init($upstreamUrl);
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_HEADER         => true,
    CURLOPT_FOLLOWLOCATION => false, // Handle redirects explicitly so browser stays on proxy.php
    CURLOPT_TIMEOUT        => 90,
    CURLOPT_CONNECTTIMEOUT => 20,
    CURLOPT_SSL_VERIFYPEER => true,
    CURLOPT_SSL_VERIFYHOST => 2,
    CURLOPT_ENCODING       => '', // Automatically decode gzip/deflate responses
    CURLOPT_CUSTOMREQUEST  => $_SERVER['REQUEST_METHOD'] ?? 'GET',
]);

// Forward request body (POST / PUT / JSON / form data)
$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
if ($method === 'HEAD') {
    // A HEAD response has no body; without this cURL waits for one and fails
    curl_setopt($ch, CURLOPT_NOBODY, true);
}
if (in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
    $rawBody = file_get_contents('php://input');
    if ($rawBody !== false && $rawBody !== '') {
        curl_setopt($ch, CURLOPT_POSTFIELDS, $rawBody);
    }
}

// Forward relevant headers.  The EHR adds authentication/CSRF headers after
// OTP verification, so do not limit forwarding to only the initial common set.
$forwardHeaders = [
    'Origin: ' . $baseOrigin,
    'Referer: ' . $baseOrigin . $path,
];
$authHeaderNames = [
    'Authorization', 'X-Auth-Token', 'X-Access-Token', 'X-Token', 'X-CSRF-Token',
];
// Some EHR resources are requested as plain <script>/<img> tags and therefore
// cannot carry the token header that the EHR API uses. Persist the token in a
// scoped HttpOnly browser cookie so the proxy can add it to those requests too.
foreach ($authHeaderNames as $authHdr) {
    $authServerKey = 'HTTP_' . strtoupper(str_replace('-', '_', $authHdr));
    $authCookieName = $targetKey . '__proxy_' . strtolower(str_replace('-', '_', $authHdr));
    if (!empty($_SERVER[$authServerKey])) {
        setcookie($authCookieName, $_SERVER[$authServerKey], [
            'path' => '/', 'httponly' => true, 'secure' => !empty($_SERVER['HTTPS']),
            'samesite' => 'Lax',
        ]);
    }
}
$forwardedHeaderNames = [
    'Accept', 'Accept-Language', 'Content-Type', 'Cookie', 'User-Agent',
    'X-Requested-With', 'Authorization', 'X-MBZ-Encrypted-Key',
    'X-Auth-Token', 'X-Access-Token', 'X-Token', 'X-CSRF-Token',
];
foreach ($forwardedHeaderNames as $hdr) {
    $serverKey = 'HTTP_' . strtoupper(str_replace('-', '_', $hdr));
    if ($hdr === 'Content-Type' && !empty($_SERVER['CONTENT_TYPE'])) {
        $forwardHeaders[] = 'Content-Type: ' . $_SERVER['CONTENT_TYPE'];
    } elseif ($hdr === 'Cookie' && !empty($_SERVER[$serverKey])) {
        // Forward only this portal's cookies (stored as "<target>__name"), prefix removed
        $cookiePrefix = $targetKey . '__';
        $cookies = [];
        foreach (explode(';', $_SERVER[$serverKey]) as $c) {
            $c = trim($c);
            if ($c !== '' && strpos($c, $cookiePrefix) === 0) {
                $cookies[] = substr($c, strlen($cookiePrefix));
            }
        }
        if ($cookies) {
            $forwardHeaders[] = 'Cookie: ' . implode('; ', $cookies);
        }
    } elseif (!empty($_SERVER[$serverKey])) {
        $forwardHeaders[] = $hdr . ': ' . $_SERVER[$serverKey];
    } elseif ($hdr !== 'Cookie') {
        $authCookieName = $targetKey . '__proxy_' . strtolower(str_replace('-', '_', $hdr));
        if (!empty($_COOKIE[$authCookieName])) {
            $forwardHeaders[] = $hdr . ': ' . $_COOKIE[$authCookieName];
        }
    }
}

// Preserve other browser-supplied application headers used by the EHR, while
// excluding hop-by-hop headers and headers that must be set by this proxy.
foreach ($_SERVER as $serverKey => $serverValue) {
    if (strpos($serverKey, 'HTTP_') !== 0 || $serverValue === '') {
        continue;
    }
    $hdr = str_replace('_', '-', substr($serverKey, 5));
    $lower = strtolower($hdr);
    if (in_array($lower, [
        'host', 'connection', 'content-length', 'transfer-encoding',
        'origin', 'referer', 'cookie', 'authorization', 'user-agent',
        'accept', 'accept-language', 'x-requested-with',
        'x-mbz-encrypted-key', 'x-auth-token', 'x-access-token', 'x-token',
        'x-csrf-token',
    ], true)) {
        continue;
    }
    $forwardHeaders[] = $hdr . ': ' . $serverValue;
}
curl_setopt($ch, CURLOPT_HTTPHEADER, $forwardHeaders);

$rawResponse = curl_exec($ch);
if ($rawResponse === false) {
    $err = curl_error($ch);
    proxy_log("FAIL {$method} [{$targetKey}] {$path} :: {$err}");
    curl_close($ch);
    http_response_code(502);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Upstream proxy error: ' . $err;
    exit;
}

$statusCode  = curl_getinfo($ch, CURLINFO_HTTP_CODE);
$headerSize  = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
$contentType = curl_getinfo($ch, CURLINFO_CONTENT_TYPE) ?: '';
$totalTime   = round((float) curl_getinfo($ch, CURLINFO_TOTAL_TIME), 2);
curl_close($ch);

$rawHeaders = substr($rawResponse, 0, $headerSize);
$body       = substr($rawResponse, $headerSize);

$logLine = "{$statusCode} {$method} [{$targetKey}] {$path} ({$contentType}, " . strlen($body) . " bytes, {$totalTime}s)";
if ($statusCode >= 400) {
    $logLine .= ' :: ' . preg_replace('/\s+/', ' ', substr($body, 0, 200));
}
proxy_log($logLine);

http_response_code($statusCode ?: 200);

// Strip iframe-blocking headers and rewrite Location / Set-Cookie headers
$blockedHeaders = [
    'x-frame-options',
    'content-security-policy',
    'content-security-policy-report-only',
    'transfer-encoding',
    'connection',
    'keep-alive',
    'proxy-authenticate',
    'proxy-authorization',
    'te',
    'trailers',
    'upgrade',
    'content-length',
    'content-encoding',
    'cross-origin-opener-policy',
    'cross-origin-embedder-policy',
    'cross-origin-resource-policy',
    'permissions-policy',
    'feature-policy',
    'strict-transport-security',
    'report-to',
    'nel',
];

$proxyPrefix = '/proxy.php?target=' . urlencode($targetKey) . '&path=';

foreach (explode("\r\n", $rawHeaders) as $line) {
    if (strpos($line, ':') === false) {
        continue;
    }
    [$name, $value] = explode(':', $line, 2);
    $trimmedName  = trim($name);
    $trimmedValue = trim($value);
    $lowerName    = strtolower($trimmedName);

    if (in_array($lowerName, $blockedHeaders, true)) {
        continue;
    }

    // Keep HTTP redirects inside proxy.php
    if ($lowerName === 'location') {
        $locParts = parse_url($trimmedValue);
        $locHost  = $locParts['host'] ?? '';
        $locPath  = $locParts['path'] ?? '/';
        $locQuery = !empty($locParts['query']) ? '&' . $locParts['query'] : '';

        if ($locHost === '' || stripos($baseOrigin, $locHost) !== false) {
            if ($locPath === '' || $locPath[0] !== '/') {
                $baseDir = preg_replace('#/[^/]*$#', '/', $path);
                $locPath = $baseDir . $locPath;
            }
            header('Location: ' . $proxyPrefix . urlencode($locPath) . $locQuery, true);
            continue;
        }
    }

    // Rewrite Set-Cookie so session cookies work on localhost/127.0.0.1
    if ($lowerName === 'set-cookie') {
        // Store as "<target>__name", always Path=/, so the cookie is sent to proxy.php
        $cookieParts = explode(';', $trimmedValue);
        $first = trim(array_shift($cookieParts));
        if (strpos($first, '=') === false) {
            continue;
        }
        $attrs = [];
        foreach ($cookieParts as $a) {
            $a = trim($a);
            $l = strtolower($a);
            if (
                $a === '' ||
                strpos($l, 'domain=') === 0 ||
                strpos($l, 'path=') === 0 ||
                $l === 'secure' ||
                strpos($l, 'samesite=') === 0 ||
                strpos($l, 'partitioned') === 0
            ) {
                continue;
            }
            $attrs[] = $a;
        }
        $attrs[] = 'Path=/';
        $attrs[] = 'SameSite=Lax';
        header('Set-Cookie: ' . $targetKey . '__' . $first . '; ' . implode('; ', $attrs), false);
        continue;
    }

    header($trimmedName . ': ' . $trimmedValue, false);
}

// Directory path of current upstream page for resolving relative links (e.g. "images/logo.png")
$currentDir = preg_replace('#/[^/]*$#', '/', $path);
if ($currentDir === '') {
    $currentDir = '/';
}

// Helper to convert any same-origin or relative URL into a proxy.php URL.
// &$currentDir is by reference so a <base href> found later is respected.
$rewriteUrl = function (string $url) use ($baseOrigin, &$currentDir, $proxyPrefix): string {
    $trimmed = trim($url);
    if (
        $trimmed === '' ||
        $trimmed[0] === '#' ||
        stripos($trimmed, 'data:') === 0 ||
        stripos($trimmed, 'javascript:') === 0 ||
        stripos($trimmed, 'mailto:') === 0 ||
        stripos($trimmed, 'tel:') === 0 ||
        stripos($trimmed, '/proxy.php?') === 0 ||
        stripos($trimmed, 'proxy.php?') === 0
    ) {
        return $url;
    }

    // Full URL pointing to the upstream origin
    if (stripos($trimmed, $baseOrigin) === 0) {
        $rest  = substr($trimmed, strlen($baseOrigin)) ?: '/';
        $parts = parse_url($rest);
        $p     = $parts['path'] ?? '/';
        $q     = !empty($parts['query']) ? '&' . $parts['query'] : '';
        return $proxyPrefix . urlencode($p) . $q;
    }

    // External third-party URL (https://... or //...) — leave untouched
    if (preg_match('#^(https?:)?//#i', $trimmed)) {
        return $url;
    }

    // Root-relative (/resources/...) or relative (images/logo.png)
    $parts = parse_url($trimmed);
    $p     = $parts['path'] ?? '';
    $q     = !empty($parts['query']) ? '&' . $parts['query'] : '';
    $fullPath = ($p !== '' && $p[0] === '/') ? $p : $currentDir . $p;

    return $proxyPrefix . urlencode($fullPath) . $q;
};

// Rewrite HTML attributes and inject client-side fetch/XHR proxy interceptor
if (stripos($contentType, 'text/html') !== false) {

    // 1. Respect <base href> so relative URLs resolve to the correct folder
    if (preg_match('/<base\b[^>]*\bhref=([\'"])([^\'"]*)\1/i', $body, $bm)) {
        $bp = parse_url($bm[2], PHP_URL_PATH) ?: '/';
        if ($bp[0] !== '/') {
            $bp = $currentDir . $bp;
        }
        $currentDir = rtrim($bp, '/') . '/';
    }

    // 2. Original upstream URL (used to fix the address Angular's router sees)
    $origQuery = $queryParams;
    if ($targetKey === 'feedback') {
        $origQuery['target'] = $targetKey; // lets the Referer identify this portal
    }
    $origUrl   = $path . (!empty($origQuery) ? '?' . http_build_query($origQuery) : '');
    $jsOrigUrl = json_encode($origUrl);

    // 3. Client-side interceptor (variables below are filled in by PHP)
    $interceptorScript = <<<HTML
<script>
(function() {
    try { history.replaceState(null, "", {$jsOrigUrl}); } catch (e) {}

    var TARGET = "{$targetKey}";
    var ORIGIN = "{$baseOrigin}";
    var CUR_DIR = "{$currentDir}";
    var PREFIX = "/proxy.php?target=" + encodeURIComponent(TARGET) + "&path=";

    function toProxy(url) {
        if (!url || typeof url !== "string") return url;
        if (url.indexOf("/proxy.php?") === 0 || url.indexOf("proxy.php?") === 0) return url;
        if (url.indexOf("data:") === 0 || url.indexOf("blob:") === 0 || url.indexOf("javascript:") === 0) return url;
        if (url.indexOf("about:") === 0 || url.indexOf("mailto:") === 0 || url.indexOf("tel:") === 0 || url.charAt(0) === "#") return url;

        if (url.indexOf(ORIGIN) === 0) {
            var rest = url.slice(ORIGIN.length) || "/";
            var qIdx = rest.indexOf("?");
            var p = qIdx >= 0 ? rest.slice(0, qIdx) : rest;
            var q = qIdx >= 0 ? "&" + rest.slice(qIdx + 1) : "";
            return PREFIX + encodeURIComponent(p) + q;
        }
        if (/^(https?:)?\/\//i.test(url)) return url;

        var qIdx2 = url.indexOf("?");
        var p2 = qIdx2 >= 0 ? url.slice(0, qIdx2) : url;
        var q2 = qIdx2 >= 0 ? "&" + url.slice(qIdx2 + 1) : "";
        var fullP = p2.charAt(0) === "/" ? p2 : CUR_DIR + p2;
        return PREFIX + encodeURIComponent(fullP) + q2;
    }

    // Keep JavaScript cookie access in step with the per-portal cookie prefix
    (function() {
        var cd = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
        if (!cd) return;
        var pre = TARGET + "__";
        Object.defineProperty(document, "cookie", {
            get: function() {
                return cd.get.call(document).split(";")
                    .map(function(c) { return c.trim(); })
                    .filter(function(c) { return c.indexOf(pre) === 0; })
                    .map(function(c) { return c.slice(pre.length); })
                    .join("; ");
            },
            set: function(v) {
                var parts = String(v).split(";");
                var out = [pre + parts.shift().trim()];
                parts.forEach(function(a) {
                    a = a.trim();
                    var l = a.toLowerCase();
                    if (l.indexOf("path=") === 0 || l.indexOf("domain=") === 0 || l === "secure" || l.indexOf("samesite=") === 0) return;
                    out.push(a);
                });
                out.push("path=/");
                cd.set.call(document, out.join("; "));
            },
            configurable: true
        });
    })();

    // Route dynamically set iframe/script/image/link/form URLs through the proxy
    function patchProp(proto, prop) {
        var d = Object.getOwnPropertyDescriptor(proto, prop);
        if (!d || !d.set) return;
        Object.defineProperty(proto, prop, {
            get: d.get,
            set: function(v) { d.set.call(this, toProxy(v)); },
            configurable: true,
            enumerable: d.enumerable
        });
    }
    patchProp(HTMLIFrameElement.prototype, "src");
    patchProp(HTMLScriptElement.prototype, "src");
    patchProp(HTMLImageElement.prototype, "src");
    patchProp(HTMLLinkElement.prototype, "href");
    patchProp(HTMLFormElement.prototype, "action");

    var origSetAttr = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function(n, v) {
        var tag = this.tagName;
        var l = String(n).toLowerCase();
        if (typeof v === "string" && (
            (l === "src" && (tag === "IFRAME" || tag === "SCRIPT" || tag === "IMG")) ||
            (l === "href" && tag === "LINK") ||
            (l === "action" && tag === "FORM")
        )) {
            v = toProxy(v);
        }
        return origSetAttr.call(this, n, v);
    };

    var origWinOpen = window.open;
    window.open = function(u, t, f) {
        return origWinOpen.call(window, toProxy(u), t, f);
    };

    // Intercept fetch() calls
    if (window.fetch) {
        var origFetch = window.fetch;
        window.fetch = function(input, init) {
            if (typeof input === "string") {
                input = toProxy(input);
            } else if (input && input.url) {
                input = new Request(toProxy(input.url), input);
            }
            return origFetch.call(this, input, init);
        };
    }

    // Intercept XMLHttpRequest.open() calls
    var origOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function(method, url) {
        var args = Array.prototype.slice.call(arguments);
        args[1] = toProxy(url);
        return origOpen.apply(this, args);
    };
})();
</script>
HTML;

    // 4. Inject interceptor at the top of <head>
    if (preg_match('/<head\b[^>]*>/i', $body)) {
        $body = preg_replace('/(<head\b[^>]*>)/i', '$1' . "\n" . $interceptorScript, $body, 1);
    } else {
        $body = $interceptorScript . "\n" . $body;
    }

    // 5a. Remove meta tags that try to block framing or restrict resources
    $body = preg_replace(
        '/<meta\b[^>]*http-equiv=[\'"]?(content-security-policy|x-frame-options)[\'"]?[^>]*>/i',
        '',
        $body
    );

    // 5. Remove the original <base> so it is not rewritten into a proxy URL
    $body = preg_replace('/<base\b[^>]*>/i', '', $body);

    // 6. Rewrite href, src, and action attributes
    $body = preg_replace_callback(
        '/\b(href|src|action)=([\'"])([^\'"]*)\2/i',
        function ($m) use ($rewriteUrl) {
            $rewritten = htmlspecialchars($rewriteUrl($m[3]), ENT_QUOTES, 'UTF-8');
            return $m[1] . '=' . $m[2] . $rewritten . $m[2];
        },
        $body
    );

    // 7. Re-add the upstream directory base after rewriting.  Using "/" here
    // breaks relative EHR assets such as w-api-call.js by moving them from
    // /EHR/ to the site root, where the upstream returns 404.
    $safeBaseHref = htmlspecialchars($currentDir, ENT_QUOTES, 'UTF-8');
    $body = preg_replace(
        '/(<head\b[^>]*>)/i',
        '$1<base href="' . $safeBaseHref . '">',
        $body,
        1
    );

} elseif (stripos($contentType, 'text/css') !== false) {
    $body = preg_replace_callback(
        '/url\(\s*([\'"]?)([^\)\'"]*)\1\s*\)/i',
        function ($m) use ($rewriteUrl) {
            return 'url(' . $m[1] . $rewriteUrl($m[2]) . $m[1] . ')';
        },
        $body
    );
}

echo $body;
