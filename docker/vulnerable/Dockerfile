FROM php:8.2-apache

# Install poppler-utils (provides pdftoppm) for PDF-to-image conversion
RUN apt-get update \
    && apt-get install -y --no-install-recommends poppler-utils \
    && rm -rf /var/lib/apt/lists/*

# Configure Apache to listen on unprivileged port 8080 so it can run as www-data
RUN mkdir -p /var/lock/apache2 /var/run/apache2 /var/www/html/uploads /var/www/html/output \
    && sed -i 's/Listen 80/Listen 8080/g' /etc/apache2/ports.conf \
    && sed -i 's/:80/:8080/g' /etc/apache2/sites-available/000-default.conf \
    && chown -R www-data:www-data /var/www/html /var/log/apache2 /var/run/apache2 /var/lock/apache2

# Apply intentionally vulnerable PHP configuration (enables RFI)
COPY docker/vulnerable/php.ini /usr/local/etc/php/conf.d/lab-vulnerable.ini

# Copy vulnerable application source code
COPY --chown=www-data:www-data src/vulnerable/ /var/www/html/

EXPOSE 8080

USER www-data
