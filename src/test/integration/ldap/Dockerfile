FROM alpine:3.25
RUN apk add --no-cache openldap openldap-back-mdb openldap-clients
COPY slapd.conf seed.ldif start.sh /app/
ENTRYPOINT ["/bin/sh", "/app/start.sh"]
