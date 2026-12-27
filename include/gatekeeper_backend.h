/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 */

#ifndef GATEKEEPER_BACKEND_H
#define GATEKEEPER_BACKEND_H

#include <gbinder.h>

#include "gatekeeper.h"

/**
 * Where a Gatekeeper HAL is found, and how to call it
 */
typedef struct {
    /** Binder device */
    const char* device;
    /** Interface name */
    const char* iface;
    /** Service name, with the instance */
    const char* service;

    /**
     * Delete the credential of a user
     *
     * @param client The client to call
     * @param uid Gatekeeper user ID
     */
    void (*delete_user)(GBinderClient* client, guint32 uid);

    /**
     * Enroll a password for a user
     *
     * @param client The client to call
     * @param uid Gatekeeper user ID
     * @param password The password
     * @return The password handle or NULL on failure
     */
    GBytes* (*enroll)(GBinderClient* client, guint32 uid, const char* password);

    /**
     * Verify a password and get an auth token
     *
     * @param client The client to call
     * @param uid Gatekeeper user ID
     * @param challenge Challenge to put in the token
     * @param handle Password handle from enroll
     * @param password The password
     * @param token Out: the auth token
     * @return TRUE on success, FALSE on failure
     */
    gboolean (*verify)(GBinderClient* client, guint32 uid, guint64 challenge,
                       GBytes* handle, const char* password, HwAuthToken* token);
} GatekeeperBackend;

extern const GatekeeperBackend gatekeeper_aidl_backend;
extern const GatekeeperBackend gatekeeper_hidl_backend;

#endif // GATEKEEPER_BACKEND_H
