FROM php:8.2-apache

# Install poppler-utils (provides /usr/bin/pdftoppm) for PDF-to-image conversion
RUN apt-get update \
    && apt-get install -y --no-install-recommends poppler-utils \
    && rm -rf /var/lib/apt/lists/*

# Enable mod_headers for HTTP security headers and configure unprivileged port 8080
RUN a2enmod headers \
    && mkdir -p /var/lock/apache2 /var/run/apache2 /var/www/html/output \
    && sed -i 's/Listen 80/Listen 8080/g' /etc/apache2/ports.conf \
    && sed -i 's/:80/:8080/g' /etc/apache2/sites-available/000-default.conf \
    && chown -R www-data:www-data /var/www/html /var/log/apache2 /var/run/apache2 /var/lock/apache2

# Apply hardened Apache security configuration (prefixed with z- so it overrides Debian's security.conf)
COPY docker/patched/apache-security.conf /etc/apache2/conf-available/z-lab-security.conf
RUN a2enconf z-lab-security

# Apply hardened PHP configuration (disables allow_url_include, allow_url_fopen, shell functions, etc.)
COPY docker/patched/php.ini /usr/local/etc/php/conf.d/lab-patched.ini

# Copy patched application source code (owned by root, read-only for www-data)
COPY --chown=root:root src/patched/ /var/www/html/
RUN chmod -R a-w /var/www/html \
    && mkdir -p /var/www/html/output \
    && chown www-data:www-data /var/www/html/output \
    && chmod 750 /var/www/html/output

EXPOSE 8080

USER www-data
