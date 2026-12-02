#include "lbr.h"

#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <limits.h>
#include <string.h>

#define LBR_RDP_TLS_MAX 32u

static size_t der_length_size(size_t length)
{
    if (length < 128) return 1;
    if (length < 256) return 2;
    return 3;
}

static uint8_t *der_length(uint8_t *dst, size_t length)
{
    if (length < 128) *dst++ = (uint8_t)length;
    else if (length < 256) { *dst++ = 0x81; *dst++ = (uint8_t)length; }
    else { *dst++ = 0x82; *dst++ = (uint8_t)(length >> 8); *dst++ = (uint8_t)length; }
    return dst;
}

static size_t credssp_challenge(uint8_t *out, size_t cap, const uint8_t *challenge, size_t length)
{
    // Compute nested ASN.1 DER lengths from the inner NTLM OCTET STRING outward to the CredSSP TSRequest SEQUENCE.
    size_t octet = 1 + der_length_size(length) + length;
    size_t token = 1 + der_length_size(octet) + octet;
    size_t item = 1 + der_length_size(token) + token;
    size_t list = 1 + der_length_size(item) + item;
    size_t field = 1 + der_length_size(list) + list;
    size_t body = 5 + field;
    size_t total = 1 + der_length_size(body) + body;
    if (length > 1100 || total > cap) return 0;

    // Encode a CredSSP v6 TSRequest SEQUENCE carrying the NTLM Type 2 challenge inside negoTokens ([1]).
    uint8_t *p = out;
    *p++ = 0x30; p = der_length(p, body);
    *p++ = 0xa0; *p++ = 3; *p++ = 2; *p++ = 1; *p++ = 6;
    *p++ = 0xa1; p = der_length(p, list);
    *p++ = 0x30; p = der_length(p, item);
    *p++ = 0x30; p = der_length(p, token);
    *p++ = 0xa0; p = der_length(p, octet);
    *p++ = 0x04; p = der_length(p, length);
    memcpy(p, challenge, length);
    return total;
}

static X509 *host_certificate(struct lbr_population *population, size_t host_index)
{
    X509 *cert = population->rdp_certs[host_index];
    if (cert) return cert;

    const struct lbr_host *host = &population->hosts[host_index];
    if (!host->hostname[0]) return NULL;
    cert = X509_new();
    X509_NAME *name = cert ? X509_get_subject_name(cert) : NULL;
    if (!cert || !name || X509_set_version(cert, 2) != 1 ||
        ASN1_INTEGER_set(X509_get_serialNumber(cert), (long)host->ip) != 1 ||
        !X509_gmtime_adj(X509_getm_notBefore(cert), -3600) ||
        !X509_gmtime_adj(X509_getm_notAfter(cert), 86400) ||
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)host->hostname, -1, -1, 0) != 1 ||
        X509_set_issuer_name(cert, name) != 1 ||
        X509_set_pubkey(cert, (EVP_PKEY *)population->rdp_tls_key) != 1 ||
        X509_sign(cert, (EVP_PKEY *)population->rdp_tls_key, EVP_sha256()) <= 0)
    {
        X509_free(cert);
        return NULL;
    }
    population->rdp_certs[host_index] = cert;
    return cert;
}

static bool tls_context(struct lbr_population *population)
{
    if (population->rdp_tls_ctx) return true;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    if (!ctx || !key || SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES128-GCM-SHA256") != 1)
    {
        SSL_CTX_free(ctx);
        EVP_PKEY_free(key);
        return false;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
    population->rdp_tls_ctx = ctx;
    population->rdp_tls_key = key;
    return true;
}

static bool tls_start(struct lbr_population *population, struct lbr_flow *flow)
{
    if (flow->rdp_tls) return true;
    if (population->rdp_tls_active >= LBR_RDP_TLS_MAX || !tls_context(population)) return false;
    X509 *cert = host_certificate(population, flow->host_index);
    SSL *ssl = cert ? SSL_new((SSL_CTX *)population->rdp_tls_ctx) : NULL;
    BIO *input = BIO_new(BIO_s_mem());
    BIO *output = BIO_new(BIO_s_mem());
    if (!ssl || !input || !output || SSL_use_certificate(ssl, cert) != 1 ||
        SSL_use_PrivateKey(ssl, (EVP_PKEY *)population->rdp_tls_key) != 1)
    {
        SSL_free(ssl);
        BIO_free(input);
        BIO_free(output);
        return false;
    }
    SSL_set_bio(ssl, input, output);
    SSL_set_accept_state(ssl);
    flow->rdp_tls = ssl;
    ++population->rdp_tls_active;
    return true;
}

void lbr_rdp_flow_close(struct lbr_population *population, struct lbr_flow *flow)
{
    if (!flow->rdp_tls) return;
    SSL_free((SSL *)flow->rdp_tls);
    flow->rdp_tls = NULL;
    --population->rdp_tls_active;
}

void lbr_rdp_cleanup(struct lbr_population *population)
{
    for (size_t i = 0; i < LBR_FLOWS_MAX; ++i) lbr_rdp_flow_close(population, &population->flows[i]);
    for (size_t i = 0; i < LBR_HOSTS_MAX; ++i) X509_free((X509 *)population->rdp_certs[i]);
    EVP_PKEY_free((EVP_PKEY *)population->rdp_tls_key);
    SSL_CTX_free((SSL_CTX *)population->rdp_tls_ctx);
    population->rdp_tls_key = NULL;
    population->rdp_tls_ctx = NULL;
}

size_t lbr_rdp_exchange(struct lbr_population *population, struct lbr_flow *flow, const uint8_t *in, size_t in_len, uint8_t *out, size_t cap, bool *close_after)
{
    *close_after = false;
    if (!tls_start(population, flow)) { *close_after = true; return 0; }
    SSL *ssl = (SSL *)flow->rdp_tls;
    BIO *input = SSL_get_rbio(ssl);
    BIO *output = SSL_get_wbio(ssl);
    if (in_len > INT_MAX || BIO_write(input, in, (int)in_len) != (int)in_len)
    {
        *close_after = true;
        return 0;
    }

    if (!SSL_is_init_finished(ssl))
    {
        int result = SSL_accept(ssl);
        if (result != 1 && SSL_get_error(ssl, result) != SSL_ERROR_WANT_READ)
            *close_after = true;
    }

    if (SSL_is_init_finished(ssl) && !*close_after)
    {
        uint8_t plain[1400];
        int received = SSL_read(ssl, plain, sizeof plain);
        if (received > 0)
        {
            const unsigned char *p = plain;
            long body_len = 0;
            int tag = 0, cls = 0;
            int parsed = ASN1_get_object(&p, &body_len, &tag, &cls, received);
            // Close TLS if the decrypted payload is not a single complete ASN.1 SEQUENCE (CredSSP TSRequest).
            if ((parsed & 0x80) || tag != V_ASN1_SEQUENCE || cls != V_ASN1_UNIVERSAL || body_len < 0 || (size_t)body_len != (size_t)received - (size_t)(p - plain))
            {
                *close_after = true;
            }
            else
            {
                const uint8_t *ntlm = NULL;
                // Scan the TSRequest payload for an embedded NTLMSSP signature.
                for (size_t i = 0; i + 12 <= (size_t)received; ++i)
                    if (memcmp(plain + i, "NTLMSSP\0", 8) == 0) { ntlm = plain + i; break; }

                uint8_t response[1400];
                size_t response_len = 0;
                // Reply to an NTLMSSP Type 1 Negotiate token with a CredSSP-wrapped Type 2 host/domain challenge.
                if (ntlm && lbr_get32le(ntlm + 8) == 1u)
                {
                    uint8_t challenge[1100];
                    size_t length = lbr_ntlm_challenge(population, &population->hosts[flow->host_index], challenge, sizeof challenge);
                    if (length) response_len = credssp_challenge(response, sizeof response, challenge, length);
                }
                // Reject Type 3 authentication or non-negotiate CredSSP messages and close the connection.
                else
                {
                    // DER-encoded CredSSP v6 TSRequest with errorCode [4] = 0xC000006D (STATUS_LOGON_FAILURE).
                    static const uint8_t refusal[] = {0x30, 0x0e, 0xa0, 0x03, 0x02, 0x01, 0x06, 0xa4, 0x07, 0x02, 0x05, 0x00, 0xc0, 0x00, 0x00, 0x6d};
                    memcpy(response, refusal, sizeof refusal);
                    response_len = sizeof refusal;
                    *close_after = true;
                }
                if (!response_len || SSL_write(ssl, response, (int)response_len) != (int)response_len)
                    *close_after = true;
            }
        }
        else
        {
            int error = SSL_get_error(ssl, received);
            if (error != SSL_ERROR_WANT_READ) *close_after = true;
        }
    }

    size_t pending = BIO_ctrl_pending(output);
    if (pending > cap || pending > INT_MAX) { *close_after = true; return 0; }
    if (pending && BIO_read(output, out, (int)pending) != (int)pending) { *close_after = true; return 0; }
    return pending;
}

size_t lbr_rdp_handshake_response(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, bool *close_after)
{
        // Match a TPKT v3 packet carrying an X.224 Connection Request (0xE0) PDU on RDP port 3389.
        if (in_len >= 11 && in[0] == 3 && in[1] == 0 && (in[5] & 0xf0u) == 0xe0u)
        {
            // When RDP negotiation data is present, return a 19-byte X.224 Connection Confirm selecting PROTOCOL_HYBRID (CredSSP=2).
            if (in_len > 11 && out_cap >= 19)
            {
                memset(out, 0, 19);
                out[0] = 3; out[1] = 0; lbr_put16be(out + 2, 19);
                out[4] = 14; out[5] = 0xd0; lbr_put16be(out + 8, 0x1234);
                out[11] = 2; out[12] = 0x1f; lbr_put16le(out + 13, 8); lbr_put32le(out + 15, 2u);
                return 19;
            }
            // Return a minimal 11-byte X.224 Connection Confirm for plain cookie-less RDP probes.
            if (out_cap >= 11)
            {
                memset(out, 0, 11);
                out[0] = 3; out[1] = 0; lbr_put16be(out + 2, 11);
                out[4] = 6; out[5] = 0xd0; lbr_put16be(out + 8, 0x1234);
                return 11;
            }
        }
        *close_after = true;
        return 0;
}
