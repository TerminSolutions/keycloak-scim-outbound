#!/bin/sh
set -eu
mkdir -p /var/lib/openldap/data
cp /app/slapd.conf /tmp/slapd.conf
printf '\nrootpw %s\n' "$(slappasswd -T /run/secrets/ldap)" >> /tmp/slapd.conf
if [ ! -f /var/lib/openldap/data/data.mdb ]; then
    slapadd -f /tmp/slapd.conf -l /app/seed.ldif
fi
chown -R ldap:ldap /var/lib/openldap/data
exec slapd -f /tmp/slapd.conf -h ldap://0.0.0.0:389 -u ldap -g ldap -d 0
