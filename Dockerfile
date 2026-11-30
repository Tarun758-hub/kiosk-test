FROM php:8.2-apache

RUN apt-get update \
    && apt-get install -y --no-install-recommends libcurl4-openssl-dev \
    && docker-php-ext-install curl \
    && a2enmod rewrite

WORKDIR /var/www/html

COPY . /var/www/html

RUN printf '%s\n' \
    '<VirtualHost *:80>' \
    '    DocumentRoot /var/www/html' \
    '    DirectoryIndex kiosk.html index.php index.html' \
    '    <Directory /var/www/html>' \
    '        AllowOverride All' \
    '        Require all granted' \
    '    </Directory>' \
    '</VirtualHost>' \
    > /etc/apache2/sites-available/000-default.conf

CMD ["sh", "-c", "APP_PORT=${PORT:-10000}; sed -i \"s/^Listen 80$/Listen ${APP_PORT}/\" /etc/apache2/ports.conf; sed -i \"s/<VirtualHost \\*:80>/<VirtualHost *:${APP_PORT}>/\" /etc/apache2/sites-available/000-default.conf; apache2-foreground"]
