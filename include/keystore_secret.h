/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 */

#ifndef KEYSTORE_SECRET_H
#define KEYSTORE_SECRET_H

typedef struct _KeystoreSecret KeystoreSecret;

/**
 * Have KeyMint and the other secure-world HALs agree their shared HMAC secret,
 * as keystore2 does on Android. Without it they cannot sign or check auth
 * tokens. This runs from the main loop, as the HALs register.
 *
 * @return A new KeystoreSecret instance or NULL without a binder device
 */
KeystoreSecret*
keystore_secret_new(void);

/**
 * Stop waiting for HALs to register and free the instance
 *
 * @param self The KeystoreSecret instance, or NULL
 */
void
keystore_secret_free(KeystoreSecret* self);

#endif // KEYSTORE_SECRET_H
