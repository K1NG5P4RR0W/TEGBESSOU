# Passerelle d'egress (E3a) — sidecar sandboxé, aucun accès DB/secrets.
# Base nginx officielle (module stream + ssl_preread compilés en standard)
# + nftables/dnsmasq/ulogd pour le filtrage L3/L4, DNS et la journalisation.
FROM nginx:1.27-alpine

# python3 + cryptography + pydantic : watcher Egress (B5.2.1.4/.8).
# iproute2 : coupure active par `ss -K` dans le netns du sas (B5.2.1.5).
RUN apk add --no-cache nftables dnsmasq ulogd ulogd-json bash \
        python3 py3-cryptography py3-pydantic iproute2 \
    && rm -f /etc/nginx/conf.d/default.conf \
    && mkdir -p /etc/dnsmasq.d /etc/egress/keys /etc/egress/dynamic /etc/egress/receipts

# Contexte de build = racine du dépôt (voir en bas pour le watcher).
COPY egress-gateway/nginx.conf /etc/egress/nginx.conf
COPY egress-gateway/nftables.conf /etc/egress/nftables.conf
COPY egress-gateway/dnsmasq.conf /etc/egress/dnsmasq.conf
COPY egress-gateway/dnsmasq-dynamic.conf /etc/egress/dnsmasq-dynamic.conf
COPY egress-gateway/ulogd.conf /etc/egress/ulogd.conf
COPY egress-gateway/entrypoint.sh /usr/local/bin/entrypoint.sh
# Modules watcher minimaux (aucune clé privée, aucun accès DB) :
# egress_policy a son import ScopeRule en TYPE_CHECKING pour ce périmètre.
# SOURCE UNIQUE (B5.2.1.9, R-1) : le contexte de build est la racine du
# dépôt (voir docker-compose.yml) et ces COPY lisent directement
# gateway/app/... — plus aucune copie manuelle watcher_app/ à resynchroniser.
COPY gateway/app/__init__.py /opt/egress-watcher/app/__init__.py
COPY gateway/app/security/__init__.py /opt/egress-watcher/app/security/__init__.py
COPY gateway/app/security/egress_policy.py /opt/egress-watcher/app/security/egress_policy.py
COPY gateway/app/security/egress_watcher.py /opt/egress-watcher/app/security/egress_watcher.py
# Filtre de réponse DNS (DEC-014 / S6-DNS-REMEDIATION) : autorisation par saut
# CNAME devant dnsmasq en mode dynamique. Stdlib seule (struct/socket/threading),
# aucune dépendance supplémentaire dans le sas.
COPY gateway/app/security/egress_dns_filter.py /opt/egress-watcher/app/security/egress_dns_filter.py
ENV PYTHONPATH=/opt/egress-watcher
RUN chmod +x /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
