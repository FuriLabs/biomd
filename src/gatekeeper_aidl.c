/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Bardia Moshiri <bardia@furilabs.com>
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 */

#include "aidl_util.h"
#include "gatekeeper_backend.h"

#include <string.h>

#define GK_AIDL "android.hardware.gatekeeper.IGatekeeper"

enum GatekeeperAidlFunctions {
    GK_AIDL_DELETE_ALL_USERS = GBINDER_FIRST_CALL_TRANSACTION, /* 1 */
    GK_AIDL_DELETE_USER,                                    /* 2 */
    GK_AIDL_ENROLL,                                         /* 3 */
    GK_AIDL_VERIFY,                                         /* 4 */
};

#define GK_AIDL_STATUS_OK           0
#define GK_AIDL_STATUS_REENROLL     1

/*
 * HardwareAuthToken { long challenge; long userId; long authenticatorId;
 *     HardwareAuthenticatorType authenticatorType; Timestamp timestamp;
 *     byte[] mac; }, Timestamp { long milliSeconds; }
 */
static gboolean
gatekeeper_aidl_read_auth_token(GBinderReader* reader, HwAuthToken* token_out)
{
    GBinderReader token, timestamp;
    gboolean non_null = FALSE;
    gboolean ok;
    const void* mac = NULL;
    gsize mac_len = 0;

    memset(token_out, 0, sizeof(*token_out));

    if (!gbinder_reader_start_parcelable(reader, &token, &non_null))
        return FALSE;

    ok = non_null &&
         gbinder_reader_read_int64(&token, &token_out->challenge) &&
         gbinder_reader_read_int64(&token, &token_out->user_id) &&
         gbinder_reader_read_int64(&token, &token_out->authenticator_id) &&
         gbinder_reader_read_int32(&token, &token_out->authenticator_type) &&
         gbinder_reader_start_parcelable(&token, &timestamp, &non_null);

    if (ok) {
        ok = non_null && gbinder_reader_read_int64(&timestamp, &token_out->timestamp_ms);
        gbinder_reader_finish_parcelable(&timestamp);
    }

    if (ok)
        mac = gbinder_reader_read_byte_array(&token, &mac_len);

    gbinder_reader_finish_parcelable(&token);

    if (!mac)
        return FALSE;

    if (mac_len > HW_AUTH_TOKEN_MAX_MAC) {
        g_warning("HardwareAuthToken carries a %zu byte mac", mac_len);
        return FALSE;
    }

    if (mac_len)
        memcpy(token_out->mac, mac, mac_len);

    token_out->mac_len = mac_len;
    return TRUE;
}

static void
gatekeeper_aidl_delete_user(GBinderClient* client, guint32 uid)
{
    GBinderLocalRequest* req;
    GBinderWriter writer;

    /* void deleteUser(in int uid); */
    req = gbinder_client_new_request2(client, GK_AIDL_DELETE_USER);
    gbinder_local_request_init_writer(req, &writer);
    gbinder_writer_append_int32(&writer, uid);

    aidl_call_void(client, GK_AIDL_DELETE_USER, req, "IGatekeeper::deleteUser");
}

static GBytes*
gatekeeper_aidl_enroll(GBinderClient* client, guint32 uid, const char* password)
{
    GBinderLocalRequest* req;
    GBinderRemoteReply* reply;
    GBinderWriter writer;
    GBinderReader reader, response;
    int status = GBINDER_STATUS_FAILED;
    gboolean non_null = FALSE;
    gint32 status_code = 0, timeout_ms = 0;
    gint64 secure_user_id = 0;
    const void* data = NULL;
    gsize len = 0;
    GBytes* handle = NULL;

    /* GatekeeperEnrollResponse enroll(in int uid, in byte[] currentPasswordHandle,
     *     in byte[] currentPassword, in byte[] desiredPassword); */
    req = gbinder_client_new_request2(client, GK_AIDL_ENROLL);
    gbinder_local_request_init_writer(req, &writer);
    gbinder_writer_append_int32(&writer, uid);
    aidl_append_byte_array(&writer, NULL, 0);
    aidl_append_byte_array(&writer, NULL, 0);
    aidl_append_byte_array(&writer, password, strlen(password));

    reply = gbinder_client_transact_sync_reply(client, GK_AIDL_ENROLL, req, &status);

    /* GatekeeperEnrollResponse { int statusCode; int timeoutMs;
     *                            long secureUserId; byte[] data; } */
    if (aidl_reply_ok(reply, status, &reader, "IGatekeeper::enroll") &&
        gbinder_reader_start_parcelable(&reader, &response, &non_null)) {
        if (non_null &&
            gbinder_reader_read_int32(&response, &status_code) &&
            gbinder_reader_read_int32(&response, &timeout_ms) &&
            gbinder_reader_read_int64(&response, &secure_user_id))
            data = gbinder_reader_read_byte_array(&response, &len);
        gbinder_reader_finish_parcelable(&response);

        if (status_code != GK_AIDL_STATUS_OK && status_code != GK_AIDL_STATUS_REENROLL)
            g_warning("IGatekeeper::enroll refused with status %d (retry in %d ms)",
                      status_code, timeout_ms);
        else if (!data || !len)
            g_warning("IGatekeeper::enroll reply did not carry a password handle");
        else
            handle = g_bytes_new(data, len);
    }

    gbinder_remote_reply_unref(reply);
    gbinder_local_request_unref(req);

    return handle;
}

static gboolean
gatekeeper_aidl_verify(GBinderClient* client, guint32 uid, guint64 challenge,
                       GBytes* handle, const char* password, HwAuthToken* token)
{
    GBinderLocalRequest* req;
    GBinderRemoteReply* reply;
    GBinderWriter writer;
    GBinderReader reader, response;
    int status = GBINDER_STATUS_FAILED;
    gboolean non_null = FALSE;
    gboolean success = FALSE;
    gint32 status_code = 0, timeout_ms = 0;
    gsize handle_len;
    const void* handle_data = g_bytes_get_data(handle, &handle_len);

    /* GatekeeperVerifyResponse verify(in int uid, in long challenge,
     *     in byte[] enrolledPasswordHandle, in byte[] providedPassword); */
    req = gbinder_client_new_request2(client, GK_AIDL_VERIFY);
    gbinder_local_request_init_writer(req, &writer);
    gbinder_writer_append_int32(&writer, uid);
    gbinder_writer_append_int64(&writer, challenge);
    aidl_append_byte_array(&writer, handle_data, handle_len);
    aidl_append_byte_array(&writer, password, strlen(password));

    reply = gbinder_client_transact_sync_reply(client, GK_AIDL_VERIFY, req, &status);

    /* GatekeeperVerifyResponse { int statusCode; int timeoutMs;
     *                            HardwareAuthToken hardwareAuthToken; } */
    if (aidl_reply_ok(reply, status, &reader, "IGatekeeper::verify") &&
        gbinder_reader_start_parcelable(&reader, &response, &non_null)) {
        if (!non_null ||
            !gbinder_reader_read_int32(&response, &status_code) ||
            !gbinder_reader_read_int32(&response, &timeout_ms))
            g_warning("IGatekeeper::verify reply was malformed");
        else if (status_code != GK_AIDL_STATUS_OK && status_code != GK_AIDL_STATUS_REENROLL)
            g_warning("IGatekeeper::verify refused with status %d (retry in %d ms)",
                      status_code, timeout_ms);
        else if (!gatekeeper_aidl_read_auth_token(&response, token))
            g_warning("IGatekeeper::verify returned an unreadable HardwareAuthToken");
        else
            success = TRUE;
        gbinder_reader_finish_parcelable(&response);
    }

    gbinder_remote_reply_unref(reply);
    gbinder_local_request_unref(req);

    return success;
}

const GatekeeperBackend gatekeeper_aidl_backend = {
    .device = "/dev/binder",
    .iface = GK_AIDL,
    .service = GK_AIDL "/default",
    .delete_user = gatekeeper_aidl_delete_user,
    .enroll = gatekeeper_aidl_enroll,
    .verify = gatekeeper_aidl_verify,
};
