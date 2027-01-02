# Публичный site block слушает только адрес edge-сети.
# Ключ JWT сюда не монтируется, а внутренние маршруты RAG обслуживает отдельный caddy-rag.
{
    servers {
        strict_sni_host on
    }
}

(mobile-false) {
    # Без профиля user шлюз не читает дополнительный CA и не запрашивает сертификаты.
}

(mobile-true) {
{$USER_DOMAIN:user.finance-ai.site} {
    bind 10.90.10.10
    tls {
        protocols tls1.3
        client_auth {
            mode require_and_verify
            trust_pool file {
                pem_file /etc/caddy/certs/ca.crt
                pem_file /etc/caddy/user-ca/ca.crt
            }
        }
    }
    @host_mismatch expression `{http.request.host} != {http.request.tls.server_name}`
    @user_api path /user/v1/*
    @unsafe_user_path expression `!{http.request.orig_uri}.matches('^/user/v1/[a-zA-Z0-9_/-]+$') || {http.request.orig_uri}.contains('//')`
    @non_user_client not header_regexp X-Edge-Client-Subject "(^|,)OU=user_device(,|$)"
    route {
        abort @host_mismatch
        request_header X-Edge-Client-Subject {tls_client_subject}
        header {
            Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
            X-Content-Type-Options "nosniff"
            X-Frame-Options "DENY"
            Referrer-Policy "strict-origin-when-cross-origin"
            Permissions-Policy "camera=(), microphone=(), geolocation=()"
            -Server
        }
        handle @user_api {
            route {
                abort @non_user_client
                abort @unsafe_user_path
                request_header -X-Client-Cert-*
                request_header -X-Proxy-Secret
                request_header -X-Owner-ID
                request_header -X-Subject
                request_header -X-User-ID
                request_body {
                    max_size 64KB
                }
                reverse_proxy user-edge:8080 {
                    header_up -X-Edge-Client-Subject
                    header_up X-Proxy-Secret "{$PROXY_USER_SECRET}"
                    header_up X-Client-Cert-Verify SUCCESS
                    header_up X-Client-Cert-Subject {tls_client_subject}
                    header_up X-Client-Cert-Issuer {tls_client_issuer}
                    header_up X-Client-Cert-Serial {tls_client_serial}
                    header_up X-Client-Cert-Fingerprint {tls_client_fingerprint}
                    header_up X-Client-Cert-Pem {tls_client_escaped_cert}
                    header_up X-Client-Cert-Der {tls_client_certificate_der_base64}
                    transport http {
                        response_header_timeout 20s
                        read_timeout 20s
                        write_timeout 20s
                    }
                }
            }
        }
        respond "Not Found" 404
    }
}

{$ENROLL_DOMAIN:enroll.finance-ai.site} {
    bind 10.90.10.10
    tls {
        protocols tls1.3
    }
    @host_mismatch expression `{http.request.host} != {http.request.tls.server_name}`
    @enroll {
        method POST
        expression `{http.request.orig_uri} in ["/enroll/v1/start", "/enroll/v1/verify", "/enroll/v1/complete", "/enroll/v1/recover"]`
    }
    @association {
        method GET
        expression `{http.request.orig_uri} in ["/.well-known/assetlinks.json", "/.well-known/apple-app-site-association"]`
    }
    route {
        abort @host_mismatch
        header {
            Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
            X-Content-Type-Options "nosniff"
            X-Frame-Options "DENY"
            Referrer-Policy "strict-origin-when-cross-origin"
            Permissions-Policy "camera=(), microphone=(), geolocation=()"
            -Server
        }
        request_header -X-Proxy-Secret
        request_header -X-Edge-Client-Subject
        request_header -X-Client-Cert-*
        request_header -X-Owner-ID
        request_header -X-Subject
        request_header -X-User-ID
        request_header -X-Real-IP
        request_header -X-Forwarded-For
        request_header -Authorization
        request_header -Cookie
        request_body {
            max_size 64KB
        }
        handle @enroll {
            header Cache-Control "no-store"
            reverse_proxy user-edge:8080 {
                header_up X-Proxy-Secret "{$PROXY_ENROLL_SECRET}"
                header_up X-Real-IP {remote_host}
                header_up X-Forwarded-For {remote_host}
                transport http {
                    response_header_timeout 20s
                    read_timeout 20s
                    write_timeout 20s
                }
            }
        }
        handle @association {
            reverse_proxy user-edge:8080 {
                header_up X-Real-IP {remote_host}
                header_up X-Forwarded-For {remote_host}
                transport http {
                    response_header_timeout 20s
                    read_timeout 20s
                    write_timeout 20s
                }
            }
        }
        respond "Not Found" 404
    }
}
}

import mobile-{$USER_API_ENABLED:false}

{$ADMIN_DOMAIN:admin.fin-ai-agent.ru}, {$ADMIN_LOCAL_DOMAIN:admin.fin-ai-agent.local} {
    bind 10.90.10.10
    tls /etc/caddy/edge/caddy.crt /etc/caddy/edge/caddy.key {
        protocols tls1.3
        client_auth {
            mode {$CADDY_CLIENT_AUTH_MODE:require_and_verify}
            trust_pool file {
                pem_file /etc/caddy/certs/ca.crt
                pem_file /etc/caddy/admin-device-renewal/ca.crt
            }
        }
    }
    @user_api path /user/v1/*
    @unsafe_user_path expression `!{http.request.orig_uri}.matches('^/user/v1/[a-zA-Z0-9_/-]+$') || {http.request.orig_uri}.contains('//')`
    @live_banks path /user/v1/banks/live /user/v1/banks/live/*
    @user_api_disabled expression "{$USER_API_ENABLED:false}" != "true"
    @user_client header_regexp X-Edge-Client-Subject "(^|,)OU=user_device(,|$)"
    @non_user_client not header_regexp X-Edge-Client-Subject "(^|,)OU=user_device(,|$)"
    @device_renewal {
        method POST
        path /api/auth/device-certificate/renew
    }
    @document_upload path /api/v2/rag/uploads /api/v2/rag/uploads/
    @admin_host_mismatch expression `{http.request.host} != {http.request.tls.server_name}`

    # Субъект сертификата в CEL имеет тип pkix.Name. Приведение string()
    # в Caddy 2.11 не имеет перегрузки и обрывает любой запрос пустым 500.
    # Replacer вызывает String() и кладёт DN в заголовок для проверки роли сертификата.
    route {
        abort @admin_host_mismatch
        request_header X-Edge-Client-Subject {tls_client_subject}
        # Заголовки стоят до handle, чтобы их получали и ответы мобильного API.
        header {
            Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
            X-Content-Type-Options "nosniff"
            X-Frame-Options "DENY"
            Referrer-Policy "strict-origin-when-cross-origin"
            Permissions-Policy "camera=(), microphone=(), geolocation=()"
            -Server
        }
        # Внутри handle Caddy сам сортирует директивы и ставит abort раньше respond.
        # Вложенный route сохраняет порядок: выключенный API отвечает 404 любому сертификату.
        handle @user_api {
            route {
                respond @live_banks "Not Found" 404
                respond @user_api_disabled "Not Found" 404
                abort @non_user_client
                abort @unsafe_user_path
                request_header -X-Client-Cert-*
                request_header -X-Proxy-Secret
                request_header -X-Owner-ID
                request_header -X-Subject
                request_header -X-User-ID
                request_body {
                    max_size 64KB
                }
                reverse_proxy user-edge:8080 {
                    header_up -X-Edge-Client-Subject
                    header_up X-Proxy-Secret "{$PROXY_USER_SECRET}"
                    header_up X-Client-Cert-Verify SUCCESS
                    header_up X-Client-Cert-Subject {tls_client_subject}
                    header_up X-Client-Cert-Issuer {tls_client_issuer}
                    header_up X-Client-Cert-Serial {tls_client_serial}
                    header_up X-Client-Cert-Fingerprint {tls_client_fingerprint}
                    header_up X-Client-Cert-Pem {tls_client_escaped_cert}
                    header_up X-Client-Cert-Der {tls_client_certificate_der_base64}
                    transport http {
                        response_header_timeout 20s
                        read_timeout 20s
                        write_timeout 20s
                    }
                }
            }
        }
        request_body @document_upload {
            max_size 3145728
        }
        request_body @device_renewal {
            max_size 64KB
        }
        @retired_client header_regexp X-Edge-Client-Subject bank_service|bank_operator|bank-simulation|agent-runtime-sim
        abort @retired_client
        abort @user_client
        # header_up удаляет поле после записи, поэтому маска там стирает
        # уже проверенные значения. Подделку снимает request_header.
        request_header -X-Client-Cert-*
        request_header -X-Proxy-Secret
        request_header -X-Owner-ID
        request_header -X-Subject
        request_header -X-User-ID
        reverse_proxy app-server:8000 {
            header_up -X-Edge-Client-Subject
            header_up Host {host}
            header_up X-Real-IP {remote_host}
            header_up X-Forwarded-For {remote_host}
            header_up X-Forwarded-Proto https
            header_up X-Proxy-Secret "{$PROXY_APP_SECRET}"
            # Плейсхолдера статуса проверки нет: непроверенный сертификат
            # обрывается на рукопожатии require_and_verify и сюда не доходит.
            header_up X-Client-Cert-Verify SUCCESS
            header_up X-Client-Cert-Subject {tls_client_subject}
            header_up X-Client-Cert-Issuer {tls_client_issuer}
            header_up X-Client-Cert-Serial {tls_client_serial}
            header_up X-Client-Cert-Fingerprint {tls_client_fingerprint}
            header_up X-Client-Cert-Pem {tls_client_escaped_cert}
            header_up X-Client-Cert-Der {tls_client_certificate_der_base64}
            transport http {
                response_header_timeout 180s
                read_timeout 180s
                write_timeout 180s
            }
        }
    }
}

# Explicitly reject unmatched edge traffic so disabled mobile routes cannot
# fall through to an implicit TLS policy or an empty 200 response.
10.90.10.10:443 {
    tls /etc/caddy/edge/caddy.crt /etc/caddy/edge/caddy.key {
        protocols tls1.3
        client_auth {
            mode require_and_verify
            trust_pool file {
                pem_file /etc/caddy/certs/ca.crt
                pem_file /etc/caddy/admin-device-renewal/ca.crt
            }
        }
    }
    abort
}

10.90.10.10:80 {
    abort
}

# Локальный healthcheck отвечает внутри контейнера.
http://127.0.0.1:80, http://localhost:80 {
    handle /health {
        respond "OK" 200
    }
    handle {
        respond "Not Found" 404
    }
}
