/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 */

#ifndef KEYSTORE_SECRET_H
#define KEYSTORE_SECRET_H

#include <glib.h>

/**
 * Have KeyMint and the other secure-world HALs agree their shared HMAC secret,
 * as keystore2 does on Android. Without it they cannot sign or check auth
 * tokens. Does nothing if they have agreed already.
 *
 * @return TRUE if they agreed, FALSE on failure or if no HAL takes part
 */
gboolean
keystore_secret_agree(void);

/**
 * Have them agree as soon as they register, and again when one is added or
 * restarts
 */
void
keystore_secret_init(void);

/**
 * Stop doing so
 */
void
keystore_secret_cleanup(void);

#endif // KEYSTORE_SECRET_H
