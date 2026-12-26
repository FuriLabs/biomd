/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Bardia Moshiri <bardia@furilabs.com>
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 */

#include "gatekeeper_backend.h"

#include <string.h>

#define GK_HIDL "android.hardware.gatekeeper@1.0::IGatekeeper"

enum GatekeeperHidlFunctions {
    GK_HIDL_ENROLL = 1,
    GK_HIDL_VERIFY = 2,
    GK_HIDL_DELETE_USER = 3,
    GK_HIDL_DELETE_ALL_USERS = 4,
};

#define GK_HIDL_STATUS_OK           0
#define GK_HIDL_STATUS_REENROLL     1

typedef struct {
    gint32 code GBINDER_ALIGNED(4);
    guint32 timeout GBINDER_ALIGNED(4);
    GBinderHidlVec data GBINDER_ALIGNED(8);
} GatekeeperResponse;

static const GatekeeperResponse*
gatekeeper_hidl_read_response(GBinderRemoteReply* reply, int status, GBinderReader* reader,
                              const char* what)
{
    const GatekeeperResponse* response;
    gint32 hidl_status = -1;

    if (!reply || status != GBINDER_STATUS_OK) {
        g_warning("%s: binder transaction failed (status %d)", what, status);
        return NULL;
    }

    gbinder_remote_reply_init_reader(reply, reader);
    if (!gbinder_reader_read_int32(reader, &hidl_status) || hidl_status != 0) {
        g_warning("%s: HAL returned status %d", what, hidl_status);
        return NULL;
    }

    response = gbinder_reader_read_hidl_struct(reader, GatekeeperResponse);
    if (!response) {
        g_warning("%s: reply carried no GatekeeperResponse", what);
        return NULL;
    }

    if (response->code != GK_HIDL_STATUS_OK && response->code != GK_HIDL_STATUS_REENROLL) {
        g_warning("%s: refused with status %d (retry in %u ms)",
                  what, response->code, response->timeout);
        return NULL;
    }

    return response;
}

static void
gatekeeper_hidl_delete_user(GBinderClient* client, guint32 uid)
{
    GBinderLocalRequest* req;
    GBinderRemoteReply* reply;
    GBinderWriter writer;
    int status = GBINDER_STATUS_FAILED;

    /* deleteUser(uint32_t uid) generates (GatekeeperResponse response); */
    req = gbinder_client_new_request(client);
    gbinder_local_request_init_writer(req, &writer);
    gbinder_writer_append_int32(&writer, uid);

    /* fails for a user it does not know, which is fine */
    reply = gbinder_client_transact_sync_reply(client, GK_HIDL_DELETE_USER, req, &status);
    g_debug("IGatekeeper@1.0::deleteUser status %d", status);

    gbinder_remote_reply_unref(reply);
    gbinder_local_request_unref(req);
}

static GBytes*
gatekeeper_hidl_enroll(GBinderClient* client, guint32 uid, const char* password)
{
    const GatekeeperResponse* response;
    GBinderLocalRequest* req;
    GBinderRemoteReply* reply;
    GBinderWriter writer;
    GBinderReader reader;
    int status = GBINDER_STATUS_FAILED;
    GBytes* handle = NULL;

    /* enroll(uint32_t uid, vec<uint8_t> currentPasswordHandle,
     *        vec<uint8_t> currentPassword, vec<uint8_t> desiredPassword)
     *     generates (GatekeeperResponse response); */
    req = gbinder_client_new_request(client);
    gbinder_local_request_init_writer(req, &writer);
    gbinder_writer_append_int32(&writer, uid);
    gbinder_writer_append_hidl_vec(&writer, NULL, 0, 1);
    gbinder_writer_append_hidl_vec(&writer, NULL, 0, 1);
    gbinder_writer_append_hidl_vec(&writer, password, strlen(password), 1);

    reply = gbinder_client_transact_sync_reply(client, GK_HIDL_ENROLL, req, &status);
    response = gatekeeper_hidl_read_response(reply, status, &reader, "IGatekeeper@1.0::enroll");
    if (response) {
        if (response->data.count && response->data.data.ptr)
            handle = g_bytes_new(response->data.data.ptr, response->data.count);
        else
            g_warning("IGatekeeper@1.0::enroll reply did not carry a password handle");
    }

    gbinder_remote_reply_unref(reply);
    gbinder_local_request_unref(req);

    return handle;
}

static gboolean
gatekeeper_hidl_verify(GBinderClient* client, guint32 uid, guint64 challenge,
                       GBytes* handle, const char* password, HwAuthToken* token)
{
    const GatekeeperResponse* response;
    GBinderLocalRequest* req;
    GBinderRemoteReply* reply;
    GBinderWriter writer;
    GBinderReader reader;
    int status = GBINDER_STATUS_FAILED;
    gboolean success = FALSE;
    gsize handle_len;
    const void* handle_data = g_bytes_get_data(handle, &handle_len);

    /* verify(uint32_t uid, uint64_t challenge,
     *        vec<uint8_t> enrolledPasswordHandle, vec<uint8_t> providedPassword)
     *     generates (GatekeeperResponse response); */
    req = gbinder_client_new_request(client);
    gbinder_local_request_init_writer(req, &writer);
    gbinder_writer_append_int32(&writer, uid);
    gbinder_writer_append_int64(&writer, challenge);
    gbinder_writer_append_hidl_vec(&writer, handle_data, (guint) handle_len, 1);
    gbinder_writer_append_hidl_vec(&writer, password, strlen(password), 1);

    reply = gbinder_client_transact_sync_reply(client, GK_HIDL_VERIFY, req, &status);
    response = gatekeeper_hidl_read_response(reply, status, &reader, "IGatekeeper@1.0::verify");
    if (response) {
        success = hw_auth_token_from_hidl(response->data.data.ptr, response->data.count, token);
        if (!success)
            g_warning("IGatekeeper@1.0::verify did not return a hw_auth_token_t");
    }

    gbinder_remote_reply_unref(reply);
    gbinder_local_request_unref(req);

    return success;
}

const GatekeeperBackend gatekeeper_hidl_backend = {
    .device = "/dev/hwbinder",
    .iface = GK_HIDL,
    .service = GK_HIDL "/default",
    .delete_user = gatekeeper_hidl_delete_user,
    .enroll = gatekeeper_hidl_enroll,
    .verify = gatekeeper_hidl_verify,
};
