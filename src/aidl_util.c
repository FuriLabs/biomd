/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Bardia Moshiri <bardia@furilabs.com>
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 */

#include "aidl_util.h"

void
aidl_append_byte_array(GBinderWriter* writer, const void* data, gsize len)
{
    static const guint8 padding[4] = { 0, 0, 0, 0 };
    const gsize aligned = (len + 3) & ~(gsize)3;

    gbinder_writer_append_int32(writer, (gint32)len);
    if (len) {
        gbinder_writer_append_bytes(writer, data, len);
        if (aligned > len)
            gbinder_writer_append_bytes(writer, padding, aligned - len);
    }
}

gboolean
aidl_reply_ok(GBinderRemoteReply* reply, int status, GBinderReader* reader, const char* what)
{
    gint32 exception = -1;

    if (status != GBINDER_STATUS_OK || !reply) {
        g_warning("%s: binder transaction failed (status %d)", what, status);
        return FALSE;
    }

    gbinder_remote_reply_init_reader(reply, reader);

    if (!gbinder_reader_read_int32(reader, &exception)) {
        g_warning("%s: reply carried no status header", what);
        return FALSE;
    }

    if (exception != 0) {
        g_warning("%s: HAL returned exception %d", what, exception);
        return FALSE;
    }

    return TRUE;
}

gboolean
aidl_call_void(GBinderClient* client, guint32 code, GBinderLocalRequest* req, const char* what)
{
    GBinderRemoteReply* reply;
    GBinderReader reader;
    int status = GBINDER_STATUS_FAILED;
    gboolean ok;

    reply = gbinder_client_transact_sync_reply(client, code, req, &status);
    ok = aidl_reply_ok(reply, status, &reader, what);

    gbinder_remote_reply_unref(reply);
    gbinder_local_request_unref(req);

    return ok;
}
