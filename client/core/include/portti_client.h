/*
 * portti client core — C ABI.
 *
 * Every operation is a method name plus JSON arguments; every result is a
 * JSON envelope the caller frees with portti_string_free():
 *
 *   {"ok": <result>}
 *   {"error": {"kind": "login_needed|denied|throttled|unavailable|invalid|io",
 *              "message": "..."}}
 *
 * Config (portti_client_new):
 *   {"portal": "login.portti", "ca_path": "/usr/local/share/certs/portti-root.pem",
 *    "state_path": "/usr/local/etc/portti/client.json"}        (or "ca_pem": "...")
 *   optional: "device_path" (default device.json next to state_path), "wg_if" ("wg0")
 *
 * Methods (portti_client_call):
 *   login    {"user": "...", "password": "..."}  native IdP; stores IdP tokens
 *   session  {}                                   exchange -> person's session on this channel
 *   status   {}                                   gateway view (+ "local" token state)
 *   logout   {}                                   end session, forget IdP tokens
 *   tick     {"margin": 90}                       keep-alive step:
 *            {"action": "ok|renewed|login_needed|no_channel|error", "status": ...}
 *   enroll   {"code": "<32 hex>", "up": true}     make a key pair here, send only the
 *                                                 public key, store the device, tunnel up
 *   device   {}                                   enrolled device (no private key) + tunnel
 *   up / down {}                                  tunnel via the platform driver (needs root)
 *
 * A client handle may be shared between threads. Calls block (network I/O).
 */
#ifndef PORTTI_CLIENT_H
#define PORTTI_CLIENT_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct PorttiClient PorttiClient;

/* Static string, do not free. */
const char *portti_core_version(void);

/* NULL on failure; *err_out (if err_out != NULL) then holds an error envelope. */
PorttiClient *portti_client_new(const char *config_json, char **err_out);

/* args_json may be NULL (= {}). Returns an envelope; never NULL except on OOM. */
char *portti_client_call(const PorttiClient *client, const char *method, const char *args_json);

void portti_string_free(char *s);
void portti_client_free(PorttiClient *client);

#ifdef __cplusplus
}
#endif

#endif
