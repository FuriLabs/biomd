/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 */

#ifndef GATEKEEPER_H
#define GATEKEEPER_H

#include <glib.h>

#define HW_AUTH_TOKEN_MAX_MAC   64
#define HW_AUTH_TOKEN_HIDL_SIZE 69

/**
 * Hardware auth token, as Gatekeeper signs it for the fingerprint HAL
 */
typedef struct {
    gint64 challenge;
    gint64 user_id;
    gint64 authenticator_id;
    gint32 authenticator_type;
    gint64 timestamp_ms;
    guint8 mac[HW_AUTH_TOKEN_MAX_MAC];
    gsize mac_len;
} HwAuthToken;

typedef struct _Gatekeeper Gatekeeper;

/**
 * Create a Gatekeeper client and look for the HAL
 *
 * @return A new Gatekeeper instance, also if there is no HAL yet
 */
Gatekeeper*
gatekeeper_new(void);

/**
 * Disconnect from the HAL and free the instance
 *
 * @param self The Gatekeeper instance, or NULL
 */
void
gatekeeper_free(Gatekeeper* self);

/**
 * Check if a Gatekeeper HAL is available. Unless still connected, this looks
 * for the AIDL HAL and then for the HIDL one.
 *
 * @param self The Gatekeeper instance
 * @return TRUE if available, FALSE otherwise
 */
gboolean
gatekeeper_is_available(Gatekeeper* self);

/**
 * Check if a user has a stored credential
 *
 * @param uid Gatekeeper user ID
 * @return TRUE if there is one, FALSE otherwise
 */
gboolean
gatekeeper_has_credential(guint32 uid);

/**
 * Get an auth token for a challenge. If the user has no credential yet, the
 * password is enrolled first.
 *
 * @param self The Gatekeeper instance
 * @param uid Gatekeeper user ID
 * @param challenge Challenge from the fingerprint HAL
 * @param password The credential
 * @param token Out: the auth token
 * @return TRUE on success, FALSE on failure
 */
gboolean
gatekeeper_get_auth_token(Gatekeeper* self, guint32 uid, guint64 challenge,
                          const char* password, HwAuthToken* token);

/**
 * Read the packed hw_auth_token_t that HIDL HALs use
 *
 * @param data The packed token
 * @param len Size of data in bytes
 * @param token Out: the auth token
 * @return TRUE on success, FALSE if the size or version is wrong
 */
gboolean
hw_auth_token_from_hidl(const void* data, gsize len, HwAuthToken* token);

/**
 * Write the packed hw_auth_token_t that HIDL HALs use
 *
 * @param token The auth token
 * @param data Out: the packed token
 * @return TRUE on success, FALSE if the MAC does not have 32 bytes
 */
gboolean
hw_auth_token_to_hidl(const HwAuthToken* token, guint8 data[HW_AUTH_TOKEN_HIDL_SIZE]);

#endif // GATEKEEPER_H
