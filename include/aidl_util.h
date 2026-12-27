/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 */

#ifndef AIDL_UTIL_H
#define AIDL_UTIL_H

#include <gbinder.h>

/**
 * Append a byte[] the way AIDL does, with its length and padded to 4 bytes
 *
 * @param writer The writer to append to
 * @param data The bytes, may be NULL if len is 0
 * @param len Number of bytes
 */
void
aidl_append_byte_array(GBinderWriter* writer, const void* data, gsize len);

/**
 * Check the status and the exception code of a reply, and log a failure
 *
 * @param reply The reply, or NULL
 * @param status Status of the transaction
 * @param reader Out: reader at the return value, only valid on success
 * @param what Name of the call for the log
 * @return TRUE if the call succeeded, FALSE otherwise
 */
gboolean
aidl_reply_ok(GBinderRemoteReply* reply, int status, GBinderReader* reader, const char* what);

/**
 * Make a synchronous call that returns nothing
 *
 * @param client The client to call
 * @param code Transaction code
 * @param req The request, this takes ownership of it
 * @param what Name of the call for the log
 * @return TRUE if the call succeeded, FALSE otherwise
 */
gboolean
aidl_call_void(GBinderClient* client, guint32 code, GBinderLocalRequest* req, const char* what);

#endif // AIDL_UTIL_H
