/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 */

#include "keystore_secret.h"
#include "aidl_util.h"

#define SHARED_SECRET_IFACE "android.hardware.security.sharedsecret.ISharedSecret"
#define BINDER_DEVICE       "/dev/binder"

#define WAIT_TIMEOUT_SEC 300

enum SharedSecretFunctions {
    GET_SHARED_SECRET_PARAMETERS = GBINDER_FIRST_CALL_TRANSACTION, /* 1 */
    COMPUTE_SHARED_SECRET,                                  /* 2 */
};

/* the instances that Android names, vendors may add others */
static const char* const instances[] = {
    SHARED_SECRET_IFACE "/default",
    SHARED_SECRET_IFACE "/strongbox",
};

struct _KeystoreSecret {
    GBinderServiceManager* sm;
    gulong handlers[G_N_ELEMENTS(instances)];
    guint timeout_id;
    guint agreed; /* number of participants in the last agreement */
};

typedef struct {
    char* service;
    GBinderRemoteObject* remote;
    GBinderClient* client;
    GBytes* seed;
    GBytes* nonce;
} Participant;

static void
participant_free(gpointer data)
{
    Participant* p = data;

    g_clear_pointer(&p->client, gbinder_client_unref);
    g_clear_pointer(&p->remote, gbinder_remote_object_unref);
    g_clear_pointer(&p->seed, g_bytes_unref);
    g_clear_pointer(&p->nonce, g_bytes_unref);
    g_free(p->service);
    g_free(p);
}

static GPtrArray*
connect_participants(KeystoreSecret* self)
{
    GPtrArray* participants = g_ptr_array_new_with_free_func(participant_free);
    char** services = gbinder_servicemanager_list_sync(self->sm);

    for (guint i = 0; services && services[i]; i++) {
        GBinderRemoteObject* remote;
        Participant* p;

        if (!g_str_has_prefix(services[i], SHARED_SECRET_IFACE "/"))
            continue;

        remote = gbinder_servicemanager_get_service_sync(self->sm, services[i], NULL);
        if (!remote)
            continue;

        p = g_new0(Participant, 1);
        p->service = g_strdup(services[i]);
        /* autoreleased, take our own reference */
        p->remote = gbinder_remote_object_ref(remote);
        p->client = gbinder_client_new(remote, SHARED_SECRET_IFACE);
        g_ptr_array_add(participants, p);
    }

    g_strfreev(services);
    return participants;
}

static GBytes*
read_bytes(GBinderReader* reader)
{
    gsize len = 0;
    const void* data = gbinder_reader_read_byte_array(reader, &len);

    return data ? g_bytes_new(data, len) : NULL;
}

/* SharedSecretParameters { byte[] seed; byte[] nonce; } getSharedSecretParameters(); */
static gboolean
get_parameters(Participant* p)
{
    GBinderLocalRequest* req;
    GBinderRemoteReply* reply;
    GBinderReader reader, params;
    int status = GBINDER_STATUS_FAILED;
    gboolean non_null = FALSE;

    g_clear_pointer(&p->seed, g_bytes_unref);
    g_clear_pointer(&p->nonce, g_bytes_unref);

    req = gbinder_client_new_request2(p->client, GET_SHARED_SECRET_PARAMETERS);
    reply = gbinder_client_transact_sync_reply(p->client, GET_SHARED_SECRET_PARAMETERS,
                                               req, &status);

    if (aidl_reply_ok(reply, status, &reader, p->service) &&
        gbinder_reader_start_parcelable(&reader, &params, &non_null)) {
        if (non_null) {
            p->seed = read_bytes(&params);
            p->nonce = read_bytes(&params);
        }
        gbinder_reader_finish_parcelable(&params);
    }

    gbinder_remote_reply_unref(reply);
    gbinder_local_request_unref(req);

    return p->seed && p->nonce;
}

/* byte[] computeSharedSecret(in SharedSecretParameters[] params); */
static GBytes*
compute_secret(Participant* p, const GPtrArray* participants)
{
    GBinderLocalRequest* req;
    GBinderRemoteReply* reply;
    GBinderWriter writer;
    GBinderReader reader;
    int status = GBINDER_STATUS_FAILED;
    GBytes* check = NULL;

    req = gbinder_client_new_request2(p->client, COMPUTE_SHARED_SECRET);
    gbinder_local_request_init_writer(req, &writer);
    gbinder_writer_append_int32(&writer, (gint32) participants->len);

    for (guint i = 0; i < participants->len; i++) {
        const Participant* from = g_ptr_array_index(participants, i);
        GBinderWriter params;
        gsize len;
        const void* data;

        gbinder_writer_start_parcelable(&writer, &params);
        data = g_bytes_get_data(from->seed, &len);
        aidl_append_byte_array(&params, data, len);
        data = g_bytes_get_data(from->nonce, &len);
        aidl_append_byte_array(&params, data, len);
        gbinder_writer_finish_parcelable(&params);
    }

    reply = gbinder_client_transact_sync_reply(p->client, COMPUTE_SHARED_SECRET, req, &status);
    if (aidl_reply_ok(reply, status, &reader, p->service))
        check = read_bytes(&reader);

    gbinder_remote_reply_unref(reply);
    gbinder_local_request_unref(req);

    return check;
}

/* every participant has to get the parameters in the same order */
static gint
compare_participants(gconstpointer a, gconstpointer b)
{
    const Participant* pa = *(Participant* const*) a;
    const Participant* pb = *(Participant* const*) b;
    int c = g_bytes_compare(pa->seed, pb->seed);

    return c ? c : g_bytes_compare(pa->nonce, pb->nonce);
}

static gboolean
agree_secret(GPtrArray* participants)
{
    GBytes* first = NULL;
    gboolean agreed = TRUE;

    for (guint i = 0; i < participants->len; i++) {
        if (!get_parameters(g_ptr_array_index(participants, i)))
            return FALSE;
    }

    g_ptr_array_sort(participants, compare_participants);

    for (guint i = 0; i < participants->len; i++) {
        GBytes* check = compute_secret(g_ptr_array_index(participants, i), participants);

        if (!check || (first && !g_bytes_equal(first, check)))
            agreed = FALSE;

        if (!first)
            first = check;
        else if (check)
            g_bytes_unref(check);
    }

    if (first)
        g_bytes_unref(first);
    return agreed;
}

static void
registered_cb(GBinderServiceManager* sm, const char* name, void* user_data)
{
    KeystoreSecret* self = user_data;
    GPtrArray* participants = connect_participants(self);

    (void) sm;
    g_debug("%s registered", name);

    /* a HAL that registers later needs a new agreement between all of them */
    if (participants->len > self->agreed) {
        if (agree_secret(participants)) {
            self->agreed = participants->len;
            g_debug("KeyMint shared secret agreed by %u participant(s)", self->agreed);
        } else {
            g_warning("KeyMint shared secret not agreed, auth tokens will not verify");
        }
    }

    g_ptr_array_unref(participants);
}

/* libgbinder lists all services every two seconds while a handler is there */
static gboolean
timeout_cb(gpointer user_data)
{
    KeystoreSecret* self = user_data;

    g_debug("No longer waiting for KeyMint shared secret participants, %u agreed", self->agreed);
    gbinder_servicemanager_remove_all_handlers(self->sm, self->handlers);
    self->timeout_id = 0;
    return G_SOURCE_REMOVE;
}

KeystoreSecret*
keystore_secret_new(void)
{
    GBinderServiceManager* sm = gbinder_servicemanager_new(BINDER_DEVICE);
    KeystoreSecret* self;

    if (!sm)
        return NULL;

    self = g_new0(KeystoreSecret, 1);
    self->sm = sm;
    for (guint i = 0; i < G_N_ELEMENTS(instances); i++)
        self->handlers[i] = gbinder_servicemanager_add_registration_handler(sm, instances[i],
                                                                            registered_cb, self);
    self->timeout_id = g_timeout_add_seconds(WAIT_TIMEOUT_SEC, timeout_cb, self);
    return self;
}

void
keystore_secret_free(KeystoreSecret* self)
{
    if (!self)
        return;

    if (self->timeout_id)
        g_source_remove(self->timeout_id);
    gbinder_servicemanager_remove_all_handlers(self->sm, self->handlers);
    gbinder_servicemanager_unref(self->sm);
    g_free(self);
}
