/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Bardia Moshiri <bardia@furilabs.com>
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 */

#include "gatekeeper_backend.h"
#include "keystore_secret.h"

#include <string.h>

#define HANDLE_DIR "/var/lib/biomd"

struct _Gatekeeper {
    const GatekeeperBackend* backend;
    GBinderServiceManager* sm;
    GBinderRemoteObject* remote;
    GBinderClient* client;
    gboolean secret_agreed;
};

static void
gatekeeper_disconnect(Gatekeeper* self)
{
    g_clear_pointer(&self->client, gbinder_client_unref);
    g_clear_pointer(&self->remote, gbinder_remote_object_unref);
    g_clear_pointer(&self->sm, gbinder_servicemanager_unref);
    self->backend = NULL;
    self->secret_agreed = FALSE;
}

static gboolean
gatekeeper_connect(Gatekeeper* self, const GatekeeperBackend* backend)
{
    self->sm = gbinder_servicemanager_new(backend->device);
    if (!self->sm)
        return FALSE;

    /* autoreleased, take our own reference */
    self->remote = gbinder_remote_object_ref(
        gbinder_servicemanager_get_service_sync(self->sm, backend->service, NULL));
    if (self->remote)
        self->client = gbinder_client_new(self->remote, backend->iface);

    if (!self->client) {
        gatekeeper_disconnect(self);
        return FALSE;
    }

    self->backend = backend;
    g_debug("Using %s", backend->service);
    return TRUE;
}

static GBytes*
gatekeeper_load_handle(guint32 uid)
{
    char* path = g_strdup_printf(HANDLE_DIR "/handle-%u.blob", uid);
    char* data = NULL;
    gsize len = 0;

    if (g_file_get_contents(path, &data, &len, NULL) && !len)
        g_clear_pointer(&data, g_free);

    g_free(path);
    return data ? g_bytes_new_take(data, len) : NULL;
}

static gboolean
gatekeeper_save_handle(guint32 uid, GBytes* handle)
{
    char* path = g_strdup_printf(HANDLE_DIR "/handle-%u.blob", uid);
    GError* error = NULL;
    gsize len;
    const char* data = g_bytes_get_data(handle, &len);
    gboolean success;

    g_mkdir_with_parents(HANDLE_DIR, 0700);
    success = g_file_set_contents_full(path, data, (gssize) len,
                                       G_FILE_SET_CONTENTS_CONSISTENT, 0600, &error);
    if (!success) {
        g_warning("Failed to store the Gatekeeper handle: %s", error->message);
        g_error_free(error);
    }

    g_free(path);
    return success;
}

Gatekeeper*
gatekeeper_new(void)
{
    Gatekeeper* self = g_new0(Gatekeeper, 1);

    gatekeeper_is_available(self);
    return self;
}

void
gatekeeper_free(Gatekeeper* self)
{
    if (!self)
        return;

    gatekeeper_disconnect(self);
    g_free(self);
}

gboolean
gatekeeper_is_available(Gatekeeper* self)
{
    if (self->client && !gbinder_remote_object_is_dead(self->remote))
        return TRUE;

    gatekeeper_disconnect(self);
    return gatekeeper_connect(self, &gatekeeper_aidl_backend) ||
           gatekeeper_connect(self, &gatekeeper_hidl_backend);
}

gboolean
gatekeeper_has_credential(guint32 uid)
{
    GBytes* handle = gatekeeper_load_handle(uid);

    if (!handle)
        return FALSE;

    g_bytes_unref(handle);
    return TRUE;
}

gboolean
gatekeeper_get_auth_token(Gatekeeper* self, guint32 uid, guint64 challenge,
                          const char* password, HwAuthToken* token)
{
    GBytes* handle;
    gboolean success;

    if (!gatekeeper_is_available(self))
        return FALSE;

    /* the HAL signs the token with this secret, devices without KeyMint have none */
    if (!self->secret_agreed)
        self->secret_agreed = keystore_secret_agree();

    handle = gatekeeper_load_handle(uid);
    if (!handle) {
        g_debug("No Gatekeeper credential for user %u, enrolling one", uid);
        self->backend->delete_user(self->client, uid);
        handle = self->backend->enroll(self->client, uid, password);
        if (!handle)
            return FALSE;
        if (!gatekeeper_save_handle(uid, handle)) {
            g_bytes_unref(handle);
            return FALSE;
        }
    }

    success = self->backend->verify(self->client, uid, challenge, handle, password, token);
    g_bytes_unref(handle);
    return success;
}

/*
 * hw_auth_token_t, packed: u8 version; u64 challenge, user_id, authenticator_id;
 * u32 authenticator_type; u64 timestamp; u8 hmac[32]. The type and the
 * timestamp are big endian.
 */
gboolean
hw_auth_token_from_hidl(const void* data, gsize len, HwAuthToken* token)
{
    const guint8* buf = data;
    guint32 type;
    guint64 timestamp;

    if (!buf || len != HW_AUTH_TOKEN_HIDL_SIZE || buf[0] != 0)
        return FALSE;

    memset(token, 0, sizeof(*token));
    memcpy(&token->challenge, buf + 1, 8);
    memcpy(&token->user_id, buf + 9, 8);
    memcpy(&token->authenticator_id, buf + 17, 8);
    memcpy(&type, buf + 25, 4);
    memcpy(&timestamp, buf + 29, 8);
    memcpy(token->mac, buf + 37, 32);
    token->authenticator_type = (gint32) GUINT32_FROM_BE(type);
    token->timestamp_ms = (gint64) GUINT64_FROM_BE(timestamp);
    token->mac_len = 32;
    return TRUE;
}

gboolean
hw_auth_token_to_hidl(const HwAuthToken* token, guint8 data[HW_AUTH_TOKEN_HIDL_SIZE])
{
    const guint32 type = GUINT32_TO_BE((guint32) token->authenticator_type);
    const guint64 timestamp = GUINT64_TO_BE((guint64) token->timestamp_ms);

    if (token->mac_len != 32)
        return FALSE;

    data[0] = 0;
    memcpy(data + 1, &token->challenge, 8);
    memcpy(data + 9, &token->user_id, 8);
    memcpy(data + 17, &token->authenticator_id, 8);
    memcpy(data + 25, &type, 4);
    memcpy(data + 29, &timestamp, 8);
    memcpy(data + 37, token->mac, 32);
    return TRUE;
}
