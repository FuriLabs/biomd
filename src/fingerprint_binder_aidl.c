/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Bardia Moshiri <bardia@furilabs.com>
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 */

#include "fingerprint_binder_aidl.h"
#include "aidl_util.h"
#include "gatekeeper.h"
#include <string.h>
#include <gbinder.h>

/*
 * Transaction codes follow the method order in the .aidl files, so the enums
 * below must stay in that order.
 */

#define BINDER_DEVICE       "/dev/binder"

#define FP_AIDL             "android.hardware.biometrics.fingerprint.IFingerprint"
#define FP_AIDL_SESSION     "android.hardware.biometrics.fingerprint.ISession"
#define FP_AIDL_CALLBACK    "android.hardware.biometrics.fingerprint.ISessionCallback"
#define FP_AIDL_CANCEL      "android.hardware.biometrics.common.ICancellationSignal"
#define FP_AIDL_SERVICE     FP_AIDL "/default"

#define DEFAULT_PASSWORD    "default_password"

/* android.hardware.biometrics.fingerprint.IFingerprint */
enum FingerprintAidlFunctions {
    FP_GET_SENSOR_PROPS = GBINDER_FIRST_CALL_TRANSACTION,   /* 1 */
    FP_CREATE_SESSION,                                      /* 2 */
};

/* answered by every stable AIDL interface */
#define AIDL_GET_INTERFACE_VERSION  0x00ffffff

/* android.hardware.biometrics.fingerprint.ISession */
enum SessionAidlFunctions {
    SESSION_GENERATE_CHALLENGE = GBINDER_FIRST_CALL_TRANSACTION, /* 1 */
    SESSION_REVOKE_CHALLENGE,                               /* 2 */
    SESSION_ENROLL,                                         /* 3 */
    SESSION_AUTHENTICATE,                                   /* 4 */
    SESSION_DETECT_INTERACTION,                             /* 5 */
    SESSION_ENUMERATE_ENROLLMENTS,                          /* 6 */
    SESSION_REMOVE_ENROLLMENTS,                             /* 7 */
    SESSION_GET_AUTHENTICATOR_ID,                           /* 8 */
    SESSION_INVALIDATE_AUTHENTICATOR_ID,                    /* 9 */
    SESSION_RESET_LOCKOUT,                                  /* 10 */
    SESSION_CLOSE,                                          /* 11 */
    SESSION_ON_POINTER_DOWN,                                /* 12 */
    SESSION_ON_POINTER_UP,                                  /* 13 */
    SESSION_ON_UI_READY,                                    /* 14 */
    /* version 2 */
    SESSION_AUTHENTICATE_WITH_CONTEXT,                      /* 15 */
    SESSION_ENROLL_WITH_CONTEXT,                            /* 16 */
    SESSION_DETECT_INTERACTION_WITH_CONTEXT,                /* 17 */
    SESSION_ON_POINTER_DOWN_WITH_CONTEXT,                   /* 18 */
    SESSION_ON_POINTER_UP_WITH_CONTEXT,                     /* 19 */
};

/* android.hardware.biometrics.fingerprint.FingerprintSensorType */
#define AIDL_SENSOR_UNDER_DISPLAY_ULTRASONIC    2
#define AIDL_SENSOR_UNDER_DISPLAY_OPTICAL       3

/* android.hardware.biometrics.common.ICancellationSignal */
enum CancellationAidlFunctions {
    CANCELLATION_CANCEL = GBINDER_FIRST_CALL_TRANSACTION,   /* 1 */
};

/* android.hardware.biometrics.fingerprint.ISessionCallback */
enum SessionCallbackAidlFunctions {
    CB_ON_CHALLENGE_GENERATED = GBINDER_FIRST_CALL_TRANSACTION, /* 1 */
    CB_ON_CHALLENGE_REVOKED,                                /* 2 */
    CB_ON_ACQUIRED,                                         /* 3 */
    CB_ON_ERROR,                                            /* 4 */
    CB_ON_ENROLLMENT_PROGRESS,                              /* 5 */
    CB_ON_AUTHENTICATION_SUCCEEDED,                         /* 6 */
    CB_ON_AUTHENTICATION_FAILED,                            /* 7 */
    CB_ON_LOCKOUT_TIMED,                                    /* 8 */
    CB_ON_LOCKOUT_PERMANENT,                                /* 9 */
    CB_ON_LOCKOUT_CLEARED,                                  /* 10 */
    CB_ON_INTERACTION_DETECTED,                             /* 11 */
    CB_ON_ENROLLMENTS_ENUMERATED,                           /* 12 */
    CB_ON_ENROLLMENTS_REMOVED,                              /* 13 */
    CB_ON_AUTHENTICATOR_ID_RETRIEVED,                       /* 14 */
    CB_ON_AUTHENTICATOR_ID_INVALIDATED,                     /* 15 */
    CB_ON_SESSION_CLOSED,                                   /* 16 */
};

/* android.hardware.biometrics.fingerprint.Error, byte backed but sent as int32 */
typedef enum {
    AIDL_ERROR_UNKNOWN = 0,
    AIDL_ERROR_HW_UNAVAILABLE = 1,
    AIDL_ERROR_UNABLE_TO_PROCESS = 2,
    AIDL_ERROR_TIMEOUT = 3,
    AIDL_ERROR_NO_SPACE = 4,
    AIDL_ERROR_CANCELED = 5,
    AIDL_ERROR_UNABLE_TO_REMOVE = 6,
    AIDL_ERROR_VENDOR = 7,
    AIDL_ERROR_BAD_CALIBRATION = 8,
    AIDL_ERROR_POWER_PRESS = 9,
} AidlError;

/* android.hardware.biometrics.fingerprint.AcquiredInfo, same byte backing */
typedef enum {
    AIDL_ACQUIRED_UNKNOWN = 0,
    AIDL_ACQUIRED_GOOD = 1,
    AIDL_ACQUIRED_PARTIAL = 2,
    AIDL_ACQUIRED_INSUFFICIENT = 3,
    AIDL_ACQUIRED_SENSOR_DIRTY = 4,
    AIDL_ACQUIRED_TOO_SLOW = 5,
    AIDL_ACQUIRED_TOO_FAST = 6,
    AIDL_ACQUIRED_VENDOR = 7,
    AIDL_ACQUIRED_START = 8,
    AIDL_ACQUIRED_TOO_DARK = 9,
    AIDL_ACQUIRED_TOO_BRIGHT = 10,
    AIDL_ACQUIRED_IMMOBILE = 11,
    AIDL_ACQUIRED_RETRYING_CAPTURE = 12,
    AIDL_ACQUIRED_LIFT_TOO_SOON = 13,
    AIDL_ACQUIRED_POWER_PRESS = 14,
} AidlAcquiredInfo;

struct _BiomFingerprintAidl {
    GBinderServiceManager* sm;

    GBinderRemoteObject* fingerprint_remote;
    GBinderClient* fingerprint_client;

    GBinderRemoteObject* session_remote;
    GBinderClient* session_client;
    GBinderLocalObject* session_callback;

    /* returned by enroll/authenticate, AIDL has no global cancel */
    GBinderRemoteObject* cancel_remote;
    GBinderClient* cancel_client;

    Gatekeeper* gatekeeper;

    gint32 hal_version;
    gint32 sensor_id;
    gint32 sensor_type;
    gint32 sensor_x;
    gint32 sensor_y;
    gint32 sensor_radius;
    gboolean available;

    /* the finger on an under-display sensor */
    gfloat finger_x;
    gfloat finger_y;
    gfloat finger_minor;
    gfloat finger_major;
    gint64 finger_down_ms;

    /* enrollment in progress, waiting for onChallengeGenerated */
    gboolean enroll_pending;
    gchar* enroll_password;
    gboolean challenge_requested;

    /* resetLockout sent, waiting for onLockoutCleared */
    gboolean lockout_reset;

    FingerprintAidlCallbacks callbacks;
    gpointer user_data;
};

static FingerprintError
fingerprint_aidl_map_error(gint32 aidl_error)
{
    switch (aidl_error) {
        case AIDL_ERROR_UNKNOWN:            return FINGERPRINT_ERROR_HW_UNAVAILABLE;
        case AIDL_ERROR_HW_UNAVAILABLE:     return FINGERPRINT_ERROR_HW_UNAVAILABLE;
        case AIDL_ERROR_UNABLE_TO_PROCESS:  return FINGERPRINT_ERROR_UNABLE_TO_PROCESS;
        case AIDL_ERROR_TIMEOUT:            return FINGERPRINT_ERROR_TIMEOUT;
        case AIDL_ERROR_NO_SPACE:           return FINGERPRINT_ERROR_NO_SPACE;
        case AIDL_ERROR_CANCELED:           return FINGERPRINT_ERROR_CANCELED;
        case AIDL_ERROR_UNABLE_TO_REMOVE:   return FINGERPRINT_ERROR_UNABLE_TO_REMOVE;
        case AIDL_ERROR_VENDOR:             return FINGERPRINT_ERROR_VENDOR;
        /* no HIDL equivalent */
        case AIDL_ERROR_BAD_CALIBRATION:    return FINGERPRINT_ERROR_UNABLE_TO_PROCESS;
        case AIDL_ERROR_POWER_PRESS:        return FINGERPRINT_ERROR_UNABLE_TO_PROCESS;
        default:                            return FINGERPRINT_ERROR_VENDOR;
    }
}

static FingerprintAcquiredInfo
fingerprint_aidl_map_acquired(gint32 aidl_info)
{
    switch (aidl_info) {
        case AIDL_ACQUIRED_GOOD:            return FINGERPRINT_ACQUIRED_GOOD;
        case AIDL_ACQUIRED_PARTIAL:         return FINGERPRINT_ACQUIRED_PARTIAL;
        case AIDL_ACQUIRED_INSUFFICIENT:    return FINGERPRINT_ACQUIRED_INSUFFICIENT;
        case AIDL_ACQUIRED_SENSOR_DIRTY:    return FINGERPRINT_ACQUIRED_IMAGER_DIRTY;
        case AIDL_ACQUIRED_TOO_SLOW:        return FINGERPRINT_ACQUIRED_TOO_SLOW;
        case AIDL_ACQUIRED_TOO_FAST:        return FINGERPRINT_ACQUIRED_TOO_FAST;
        case AIDL_ACQUIRED_VENDOR:          return FINGERPRINT_ACQUIRED_VENDOR;
        /* no HIDL equivalent */
        case AIDL_ACQUIRED_UNKNOWN:         return FINGERPRINT_ACQUIRED_INSUFFICIENT;
        case AIDL_ACQUIRED_START:           return FINGERPRINT_ACQUIRED_GOOD;
        default:                            return FINGERPRINT_ACQUIRED_INSUFFICIENT;
    }
}

/*
 * HardwareAuthToken { long challenge; long userId; long authenticatorId;
 *     HardwareAuthenticatorType authenticatorType; Timestamp timestamp;
 *     byte[] mac; }, Timestamp { long milliSeconds; }
 */
static void
fingerprint_aidl_write_auth_token(GBinderWriter* writer, const HwAuthToken* hat)
{
    static const HwAuthToken empty = { 0 };
    GBinderWriter token, timestamp;

    if (!hat)
        hat = &empty;

    gbinder_writer_start_parcelable(writer, &token);
    gbinder_writer_append_int64(&token, hat->challenge);
    gbinder_writer_append_int64(&token, hat->user_id);
    gbinder_writer_append_int64(&token, hat->authenticator_id);
    gbinder_writer_append_int32(&token, hat->authenticator_type);

    gbinder_writer_start_parcelable(&token, &timestamp);
    gbinder_writer_append_int64(&timestamp, hat->timestamp_ms);
    gbinder_writer_finish_parcelable(&timestamp);

    aidl_append_byte_array(&token, hat->mac, hat->mac_len);
    gbinder_writer_finish_parcelable(&token);
}

static void
fingerprint_aidl_take_cancel_signal(BiomFingerprintAidl* self, GBinderReader* reader)
{
    GBinderRemoteObject* obj;

    g_clear_pointer(&self->cancel_client, gbinder_client_unref);
    g_clear_pointer(&self->cancel_remote, gbinder_remote_object_unref);

    obj = gbinder_reader_read_object(reader);
    if (obj) {
        self->cancel_remote = obj;
        self->cancel_client = gbinder_client_new(obj, FP_AIDL_CANCEL);
    } else {
        g_debug("Operation returned no cancellation signal; cancel will be a no-op");
    }
}

/* ICancellationSignal enroll(in HardwareAuthToken hat); */
static gboolean
fingerprint_aidl_send_enroll(BiomFingerprintAidl* self, const HwAuthToken* hat)
{
    GBinderLocalRequest* req;
    GBinderRemoteReply* reply;
    GBinderWriter writer;
    GBinderReader reader;
    int status = GBINDER_STATUS_FAILED;
    gboolean success = FALSE;

    req = gbinder_client_new_request2(self->session_client, SESSION_ENROLL);
    gbinder_local_request_init_writer(req, &writer);
    fingerprint_aidl_write_auth_token(&writer, hat);

    reply = gbinder_client_transact_sync_reply(self->session_client, SESSION_ENROLL,
                                               req, &status);

    if (aidl_reply_ok(reply, status, &reader, "ISession::enroll")) {
        fingerprint_aidl_take_cancel_signal(self, &reader);
        success = TRUE;
    }

    gbinder_remote_reply_unref(reply);
    gbinder_local_request_unref(req);

    return success;
}

static void
fingerprint_aidl_forget_password(BiomFingerprintAidl* self)
{
    if (self->enroll_password) {
        explicit_bzero(self->enroll_password, strlen(self->enroll_password));
        g_clear_pointer(&self->enroll_password, g_free);
    }
}

/* enrollment, continued once onChallengeGenerated has brought the challenge */
static void
fingerprint_aidl_enroll_with_challenge(BiomFingerprintAidl* self, gint64 challenge)
{
    HwAuthToken auth_token;
    gboolean have_token = FALSE;
    gboolean success;

    self->enroll_pending = FALSE;
    memset(&auth_token, 0, sizeof(auth_token));

    have_token = gatekeeper_get_auth_token(self->gatekeeper, 0, (guint64)challenge,
                                           self->enroll_password, &auth_token);

    fingerprint_aidl_forget_password(self);

    if (!have_token)
        g_debug("Could not mint an auth token; enrolling with an empty one");

    success = fingerprint_aidl_send_enroll(self, have_token ? &auth_token : NULL);
    explicit_bzero(&auth_token, sizeof(auth_token));

    if (!success && self->callbacks.error)
        self->callbacks.error(self->user_data, FINGERPRINT_ERROR_UNABLE_TO_PROCESS, 0);
}

/* void resetLockout(in HardwareAuthToken hat); */
static gboolean
fingerprint_aidl_reset_lockout(BiomFingerprintAidl* self)
{
    GBinderLocalRequest* req;
    GBinderWriter writer;
    HwAuthToken auth_token;

    /* the HAL checks the token's age, not its challenge */
    if (!gatekeeper_get_auth_token(self->gatekeeper, 0, 0, DEFAULT_PASSWORD, &auth_token)) {
        g_warning("Could not get an auth token to reset the lockout with");
        return FALSE;
    }

    req = gbinder_client_new_request2(self->session_client, SESSION_RESET_LOCKOUT);
    gbinder_local_request_init_writer(req, &writer);
    fingerprint_aidl_write_auth_token(&writer, &auth_token);
    explicit_bzero(&auth_token, sizeof(auth_token));

    return aidl_call_void(self->session_client, SESSION_RESET_LOCKOUT, req,
                          "ISession::resetLockout");
}

/*
 * Lockout is part of Error on HIDL. Limiting the attempts is up to the client,
 * so report it once the HAL can identify again.
 */
static void
fingerprint_aidl_report_lockout(BiomFingerprintAidl* self)
{
    self->lockout_reset = FALSE;
    if (self->callbacks.error)
        self->callbacks.error(self->user_data, FINGERPRINT_ERROR_LOCKOUT, 0);
}

static int
fingerprint_aidl_handle_challenge_generated(BiomFingerprintAidl* self, GBinderReader* reader)
{
    gint64 challenge;

    /* void onChallengeGenerated(in long challenge); */
    if (!gbinder_reader_read_int64(reader, &challenge)) {
        g_warning("Failed to parse ISessionCallback::onChallengeGenerated payload");
        return GBINDER_STATUS_FAILED;
    }

    g_debug("onChallengeGenerated");

    self->challenge_requested = FALSE;

    if (self->enroll_pending)
        fingerprint_aidl_enroll_with_challenge(self, challenge);

    return GBINDER_STATUS_OK;
}

static int
fingerprint_aidl_handle_acquired(BiomFingerprintAidl* self, GBinderReader* reader)
{
    gint32 info, vendor_code;

    /* void onAcquired(in AcquiredInfo info, in int vendorCode); */
    if (gbinder_reader_read_int32(reader, &info) &&
        gbinder_reader_read_int32(reader, &vendor_code)) {

        g_debug("onAcquired info: %d, vendor_code: %d", info, vendor_code);

        if (self->callbacks.acquired)
            self->callbacks.acquired(self->user_data,
                                     fingerprint_aidl_map_acquired(info),
                                     (guint32)vendor_code);

        return GBINDER_STATUS_OK;
    }

    g_warning("Failed to parse ISessionCallback::onAcquired payload");
    return GBINDER_STATUS_FAILED;
}

static int
fingerprint_aidl_handle_error(BiomFingerprintAidl* self, GBinderReader* reader)
{
    gint32 error, vendor_code;

    /* void onError(in Error error, in int vendorCode); */
    if (gbinder_reader_read_int32(reader, &error) &&
        gbinder_reader_read_int32(reader, &vendor_code)) {

        g_debug("onError error: %d, vendor_code: %d", error, vendor_code);

        /* late, from the identification that ended in the lockout */
        if (self->lockout_reset && error == AIDL_ERROR_CANCELED)
            return GBINDER_STATUS_OK;

        /* the HAL refused to reset the lockout */
        if (self->lockout_reset) {
            fingerprint_aidl_report_lockout(self);
            return GBINDER_STATUS_OK;
        }

        if (self->callbacks.error)
            self->callbacks.error(self->user_data,
                                  fingerprint_aidl_map_error(error),
                                  (guint32)vendor_code);

        return GBINDER_STATUS_OK;
    }

    g_warning("Failed to parse ISessionCallback::onError payload");
    return GBINDER_STATUS_FAILED;
}

static int
fingerprint_aidl_handle_enrollment_progress(BiomFingerprintAidl* self, GBinderReader* reader)
{
    gint32 enrollment_id, remaining;

    /* void onEnrollmentProgress(in int enrollmentId, int remaining); */
    if (gbinder_reader_read_int32(reader, &enrollment_id) &&
        gbinder_reader_read_int32(reader, &remaining)) {

        g_debug("onEnrollmentProgress enrollment_id: %d, remaining: %d",
                enrollment_id, remaining);

        if (self->callbacks.enroll_result)
            self->callbacks.enroll_result(self->user_data, (guint32)enrollment_id,
                                          0 /* no group on AIDL */, (guint32)remaining);

        return GBINDER_STATUS_OK;
    }

    g_warning("Failed to parse ISessionCallback::onEnrollmentProgress payload");
    return GBINDER_STATUS_FAILED;
}

static int
fingerprint_aidl_handle_authentication_succeeded(BiomFingerprintAidl* self, GBinderReader* reader)
{
    gint32 enrollment_id;

    /* void onAuthenticationSucceeded(in int enrollmentId, in HardwareAuthToken hat); */
    if (gbinder_reader_read_int32(reader, &enrollment_id)) {
        g_debug("onAuthenticationSucceeded enrollment_id: %d", enrollment_id);

        if (self->callbacks.authenticated)
            self->callbacks.authenticated(self->user_data, (guint32)enrollment_id, 0);

        return GBINDER_STATUS_OK;
    }

    g_warning("Failed to parse ISessionCallback::onAuthenticationSucceeded payload");
    return GBINDER_STATUS_FAILED;
}

static int
fingerprint_aidl_handle_authentication_failed(BiomFingerprintAidl* self)
{
    g_debug("onAuthenticationFailed");

    /* the HAL keeps identifying; HIDL reports a miss as finger 0 */
    if (self->callbacks.authenticated)
        self->callbacks.authenticated(self->user_data, 0, 0);

    return GBINDER_STATUS_OK;
}

/*
 * AIDL reports all ids in one array, HIDL one per callback with a remaining
 * count. replay the array that way, with one call for an empty array.
 */
static int
fingerprint_aidl_replay_id_array(BiomFingerprintAidl* self, GBinderReader* reader,
                                 void (*cb)(gpointer, guint32, guint32, guint32),
                                 const char* what)
{
    gint32 count = 0;
    gint32 i;

    if (!gbinder_reader_read_int32(reader, &count)) {
        g_warning("Failed to parse %s payload", what);
        return GBINDER_STATUS_FAILED;
    }

    /* null array is -1 */
    if (count < 0)
        count = 0;

    g_debug("%s: %d enrollment(s)", what, count);

    if (count == 0) {
        if (cb)
            cb(self->user_data, 0, 0, 0);
        return GBINDER_STATUS_OK;
    }

    for (i = 0; i < count; i++) {
        gint32 id;

        if (!gbinder_reader_read_int32(reader, &id)) {
            g_warning("Failed to parse %s entry %d", what, i);
            return GBINDER_STATUS_FAILED;
        }

        if (cb)
            cb(self->user_data, (guint32)id, 0, (guint32)(count - 1 - i));
    }

    return GBINDER_STATUS_OK;
}

static GBinderLocalReply*
fingerprint_aidl_session_callback(GBinderLocalObject* obj, GBinderRemoteRequest* req,
                                  guint code, guint flags, int* status, void* user_data)
{
    BiomFingerprintAidl* self = (BiomFingerprintAidl*) user_data;
    const char* iface = gbinder_remote_request_interface(req);

    (void) flags;

    if (!g_strcmp0(iface, FP_AIDL_CALLBACK)) {
        GBinderReader reader;
        gbinder_remote_request_init_reader(req, &reader);

        switch (code) {
        case CB_ON_ACQUIRED:
            *status = fingerprint_aidl_handle_acquired(self, &reader);
            break;
        case CB_ON_ERROR:
            *status = fingerprint_aidl_handle_error(self, &reader);
            break;
        case CB_ON_ENROLLMENT_PROGRESS:
            *status = fingerprint_aidl_handle_enrollment_progress(self, &reader);
            break;
        case CB_ON_AUTHENTICATION_SUCCEEDED:
            *status = fingerprint_aidl_handle_authentication_succeeded(self, &reader);
            break;
        case CB_ON_AUTHENTICATION_FAILED:
            *status = fingerprint_aidl_handle_authentication_failed(self);
            break;
        case CB_ON_ENROLLMENTS_ENUMERATED:
            *status = fingerprint_aidl_replay_id_array(self, &reader,
                self->callbacks.enumerate, "onEnrollmentsEnumerated");
            break;
        case CB_ON_ENROLLMENTS_REMOVED:
            *status = fingerprint_aidl_replay_id_array(self, &reader,
                self->callbacks.removed, "onEnrollmentsRemoved");
            break;
        case CB_ON_LOCKOUT_TIMED:
        case CB_ON_LOCKOUT_PERMANENT:
            g_debug("onLockout (code %u)", code);
            /* the HAL may answer before the call returns */
            self->lockout_reset = TRUE;
            if (!fingerprint_aidl_reset_lockout(self))
                fingerprint_aidl_report_lockout(self);
            *status = GBINDER_STATUS_OK;
            break;
        case CB_ON_CHALLENGE_GENERATED:
            *status = fingerprint_aidl_handle_challenge_generated(self, &reader);
            break;
        case CB_ON_LOCKOUT_CLEARED:
            g_debug("onLockoutCleared");
            if (self->lockout_reset)
                fingerprint_aidl_report_lockout(self);
            *status = GBINDER_STATUS_OK;
            break;
        case CB_ON_CHALLENGE_REVOKED:
        case CB_ON_INTERACTION_DETECTED:
        case CB_ON_AUTHENTICATOR_ID_RETRIEVED:
        case CB_ON_AUTHENTICATOR_ID_INVALIDATED:
        case CB_ON_SESSION_CLOSED:
            g_debug("ISessionCallback %u acknowledged", code);
            *status = GBINDER_STATUS_OK;
            break;
        default:
            g_warning("ISessionCallback %u unknown callback", code);
            *status = GBINDER_STATUS_FAILED;
            break;
        }
    } else {
        g_warning("Session callback event unhandled: %s %u", iface, code);
        *status = GBINDER_STATUS_FAILED;
    }

    /* all ISessionCallback methods return void */
    return (*status == GBINDER_STATUS_OK) ? gbinder_local_reply_append_int32
        (gbinder_local_object_new_reply(obj), 0) : NULL;
}

/* int getInterfaceVersion(); */
static gint32
fingerprint_aidl_get_hal_version(BiomFingerprintAidl* self)
{
    GBinderLocalRequest* req;
    GBinderRemoteReply* reply;
    GBinderReader reader;
    int status = GBINDER_STATUS_FAILED;
    gint32 version = 1;

    req = gbinder_client_new_request2(self->fingerprint_client, AIDL_GET_INTERFACE_VERSION);
    reply = gbinder_client_transact_sync_reply(self->fingerprint_client,
                                               AIDL_GET_INTERFACE_VERSION, req, &status);
    if (aidl_reply_ok(reply, status, &reader, "IFingerprint::getInterfaceVersion"))
        gbinder_reader_read_int32(&reader, &version);

    gbinder_remote_reply_unref(reply);
    gbinder_local_request_unref(req);

    return version;
}

/* SensorLocation { int displayId; int sensorLocationX; int sensorLocationY;
 *                  int sensorRadius; ... } */
static gboolean
fingerprint_aidl_read_sensor_location(BiomFingerprintAidl* self, GBinderReader* props)
{
    GBinderReader location;
    gboolean non_null = FALSE;
    gint32 display_id, x, y, radius;

    if (!gbinder_reader_start_parcelable(props, &location, &non_null))
        return FALSE;

    /* keep the first one */
    if (non_null &&
        gbinder_reader_read_int32(&location, &display_id) &&
        gbinder_reader_read_int32(&location, &x) &&
        gbinder_reader_read_int32(&location, &y) &&
        gbinder_reader_read_int32(&location, &radius) &&
        !self->sensor_radius) {
        self->sensor_x = x;
        self->sensor_y = y;
        self->sensor_radius = radius;
    }

    gbinder_reader_finish_parcelable(&location);
    return TRUE;
}

/*
 * SensorProps { CommonProps commonProps; FingerprintSensorType sensorType;
 *               SensorLocation[] sensorLocations; ... },
 * CommonProps { int sensorId; ... }. Only the first sensor is used.
 */
static void
fingerprint_aidl_read_sensor_props(BiomFingerprintAidl* self)
{
    GBinderLocalRequest* req;
    GBinderRemoteReply* reply;
    GBinderReader reader, props, common;
    int status = GBINDER_STATUS_FAILED;
    gboolean non_null = FALSE;
    gboolean found = FALSE;
    gint32 count = 0, locations = 0;

    req = gbinder_client_new_request2(self->fingerprint_client, FP_GET_SENSOR_PROPS);
    reply = gbinder_client_transact_sync_reply(self->fingerprint_client,
                                                FP_GET_SENSOR_PROPS, req, &status);

    if (aidl_reply_ok(reply, status, &reader, "IFingerprint::getSensorProps") &&
        gbinder_reader_read_int32(&reader, &count) && count > 0 &&
        gbinder_reader_start_parcelable(&reader, &props, &non_null)) {
        if (non_null && gbinder_reader_start_parcelable(&props, &common, &non_null)) {
            found = non_null && gbinder_reader_read_int32(&common, &self->sensor_id);
            gbinder_reader_finish_parcelable(&common);
        }

        if (found &&
            gbinder_reader_read_int32(&props, &self->sensor_type) &&
            gbinder_reader_read_int32(&props, &locations)) {
            while (locations > 0 && fingerprint_aidl_read_sensor_location(self, &props))
                locations--;
        }

        gbinder_reader_finish_parcelable(&props);
    }

    if (found) {
        g_debug("Fingerprint sensor %d: type %d at %d,%d radius %d", self->sensor_id,
                self->sensor_type, self->sensor_x, self->sensor_y, self->sensor_radius);
    } else {
        g_warning("Could not read a sensor id out of getSensorProps, assuming 0");
        self->sensor_id = 0;
    }

    gbinder_remote_reply_unref(reply);
    gbinder_local_request_unref(req);
}

static gboolean
fingerprint_aidl_create_session(BiomFingerprintAidl* self)
{
    GBinderLocalRequest* req;
    GBinderRemoteReply* reply;
    GBinderWriter writer;
    GBinderReader reader;
    int status = GBINDER_STATUS_FAILED;
    gboolean success = FALSE;

    /* ISession createSession(in int sensorId, in int userId, in ISessionCallback cb); */
    req = gbinder_client_new_request2(self->fingerprint_client, FP_CREATE_SESSION);
    gbinder_local_request_init_writer(req, &writer);
    gbinder_writer_append_int32(&writer, self->sensor_id);
    gbinder_writer_append_int32(&writer, 0 /* userId */);
    gbinder_writer_append_local_object(&writer, self->session_callback);

    reply = gbinder_client_transact_sync_reply(self->fingerprint_client,
                                                FP_CREATE_SESSION, req, &status);

    if (aidl_reply_ok(reply, status, &reader, "IFingerprint::createSession")) {
        self->session_remote = gbinder_reader_read_object(&reader);
        if (self->session_remote) {
            self->session_client = gbinder_client_new(self->session_remote, FP_AIDL_SESSION);
            success = (self->session_client != NULL);
        } else {
            g_warning("IFingerprint::createSession returned no session object");
        }
    }

    gbinder_remote_reply_unref(reply);
    gbinder_local_request_unref(req);

    return success;
}

BiomFingerprintAidl*
fingerprint_aidl_init(const FingerprintAidlCallbacks* callbacks, gpointer user_data)
{
    GBinderServiceManager* sm;
    GBinderRemoteObject* fingerprint_remote;
    BiomFingerprintAidl* self;

    g_debug("Initializing fingerprint AIDL interface");

    sm = gbinder_servicemanager_new(BINDER_DEVICE);
    if (!sm) {
        g_debug("Failed to create gbinder service manager for %s", BINDER_DEVICE);
        return NULL;
    }

    fingerprint_remote = gbinder_servicemanager_get_service_sync(sm, FP_AIDL_SERVICE, NULL);
    if (!fingerprint_remote) {
        g_debug("%s is not registered", FP_AIDL_SERVICE);
        gbinder_servicemanager_unref(sm);
        return NULL;
    }

    self = g_new0(BiomFingerprintAidl, 1);
    self->sm = sm;
    /* autoreleased, take our own reference */
    self->fingerprint_remote = gbinder_remote_object_ref(fingerprint_remote);
    self->available = FALSE;

    if (callbacks)
        self->callbacks = *callbacks;

    self->user_data = user_data;

    self->fingerprint_client = gbinder_client_new(self->fingerprint_remote, FP_AIDL);
    if (!self->fingerprint_client) {
        g_debug("Failed to create fingerprint client");
        fingerprint_aidl_cleanup(self);
        return NULL;
    }

    /* the HAL is @VintfStability and requires the same of the callback */
    self->session_callback = gbinder_servicemanager_new_local_object(sm, FP_AIDL_CALLBACK, fingerprint_aidl_session_callback, self);
    if (!self->session_callback) {
        g_warning("Failed to create session callback object");
        fingerprint_aidl_cleanup(self);
        return NULL;
    }
    gbinder_local_object_set_stability(self->session_callback, GBINDER_STABILITY_VINTF);

    self->hal_version = fingerprint_aidl_get_hal_version(self);
    fingerprint_aidl_read_sensor_props(self);

    if (!fingerprint_aidl_create_session(self)) {
        g_warning("Failed to open an AIDL fingerprint session");
        fingerprint_aidl_cleanup(self);
        return NULL;
    }

    /* only needed for enrollment */
    self->gatekeeper = gatekeeper_new();
    if (!gatekeeper_is_available(self->gatekeeper))
        g_warning("No Gatekeeper HAL found; enrollment may be refused by the HAL");

    self->available = TRUE;
    g_debug("Fingerprint AIDL initialization complete, sensor id: %d", self->sensor_id);

    return self;
}

gboolean
fingerprint_aidl_is_available(BiomFingerprintAidl* self)
{
    return self && self->available;
}

gboolean
fingerprint_aidl_setup(BiomFingerprintAidl* self)
{
    GBinderLocalRequest* req;

    if (!self || !self->available)
        return FALSE;

    req = gbinder_client_new_request2(self->session_client, SESSION_ENUMERATE_ENROLLMENTS);
    return aidl_call_void(self->session_client, SESSION_ENUMERATE_ENROLLMENTS,
                          req, "ISession::enumerateEnrollments");
}

gboolean
fingerprint_aidl_perform_enrollment(BiomFingerprintAidl* self, const gchar* password,
                                    guint32 timeout_sec)
{
    GBinderLocalRequest* req;

    if (!self || !self->available) {
        g_warning("Fingerprint AIDL interface not available for enrollment");
        return FALSE;
    }

    /* AIDL enroll has no timeout */
    (void) timeout_sec;

    g_debug("Starting AIDL fingerprint enrollment sequence");

    if (!password)
        password = DEFAULT_PASSWORD;

    if (!gatekeeper_is_available(self->gatekeeper)) {
        g_debug("No Gatekeeper; enrolling with an empty auth token");
        return fingerprint_aidl_send_enroll(self, NULL);
    }

    fingerprint_aidl_forget_password(self);
    self->enroll_password = g_strdup(password);
    self->enroll_pending = TRUE;

    /* one is on its way already, from an enrollment that was cancelled */
    if (self->challenge_requested)
        return TRUE;

    /* void generateChallenge(); enrollment continues in onChallengeGenerated */
    self->challenge_requested = TRUE;
    req = gbinder_client_new_request2(self->session_client, SESSION_GENERATE_CHALLENGE);
    if (!aidl_call_void(self->session_client, SESSION_GENERATE_CHALLENGE, req,
                        "ISession::generateChallenge")) {
        self->challenge_requested = FALSE;
        self->enroll_pending = FALSE;
        fingerprint_aidl_forget_password(self);
        return FALSE;
    }

    return TRUE;
}

gboolean
fingerprint_aidl_perform_authentication(BiomFingerprintAidl* self)
{
    GBinderLocalRequest* req;
    GBinderRemoteReply* reply;
    GBinderWriter writer;
    GBinderReader reader;
    int status = GBINDER_STATUS_FAILED;
    gboolean success = FALSE;

    if (!self || !self->available) {
        g_debug("Fingerprint AIDL interface not available for authentication");
        return FALSE;
    }

    /* ICancellationSignal authenticate(in long operationId); */
    req = gbinder_client_new_request2(self->session_client, SESSION_AUTHENTICATE);
    gbinder_local_request_init_writer(req, &writer);
    gbinder_writer_append_int64(&writer, 0);

    reply = gbinder_client_transact_sync_reply(self->session_client, SESSION_AUTHENTICATE,
                                                req, &status);

    if (aidl_reply_ok(reply, status, &reader, "ISession::authenticate")) {
        fingerprint_aidl_take_cancel_signal(self, &reader);
        success = TRUE;
    }

    gbinder_remote_reply_unref(reply);
    gbinder_local_request_unref(req);

    return success;
}

gboolean
fingerprint_aidl_cancel_operation(BiomFingerprintAidl* self)
{
    GBinderLocalRequest* req;
    int status;
    gboolean ok;

    if (!self || !self->available)
        return FALSE;

    if (self->enroll_pending) {
        /* enroll() is not sent yet, so there is nothing to cancel in the HAL */
        g_debug("Enrollment cancelled while waiting for the challenge");
        self->enroll_pending = FALSE;
        fingerprint_aidl_forget_password(self);
        if (self->callbacks.error)
            self->callbacks.error(self->user_data, FINGERPRINT_ERROR_CANCELED, 0);
        return TRUE;
    }

    if (self->lockout_reset) {
        /* the HAL has ended the identification already */
        self->lockout_reset = FALSE;
        return TRUE;
    }

    if (!self->cancel_client) {
        g_debug("No operation to cancel");
        return FALSE;
    }

    /* oneway void cancel(); */
    req = gbinder_client_new_request2(self->cancel_client, CANCELLATION_CANCEL);
    status = gbinder_client_transact_sync_oneway(self->cancel_client, CANCELLATION_CANCEL, req);
    gbinder_local_request_unref(req);
    ok = (status == GBINDER_STATUS_OK);
    if (!ok)
        g_warning("ICancellationSignal::cancel failed: %d", status);

    g_clear_pointer(&self->cancel_client, gbinder_client_unref);
    g_clear_pointer(&self->cancel_remote, gbinder_remote_object_unref);

    return ok;
}

gboolean
fingerprint_aidl_remove_fingerprint(BiomFingerprintAidl* self, guint32 finger_id)
{
    GBinderLocalRequest* req;
    GBinderWriter writer;

    if (!self || !self->available)
        return FALSE;

    /* void removeEnrollments(in int[] enrollmentIds); */
    req = gbinder_client_new_request2(self->session_client, SESSION_REMOVE_ENROLLMENTS);
    gbinder_local_request_init_writer(req, &writer);
    gbinder_writer_append_int32(&writer, 1);
    gbinder_writer_append_int32(&writer, (gint32)finger_id);

    return aidl_call_void(self->session_client, SESSION_REMOVE_ENROLLMENTS,
                          req, "ISession::removeEnrollments");
}

FingerprintSensorType
fingerprint_aidl_get_sensor_type(const BiomFingerprintAidl* self)
{
    if (!self)
        return SENSOR_UNKNOWN;

    switch (self->sensor_type) {
    case AIDL_SENSOR_UNDER_DISPLAY_OPTICAL:
        return SENSOR_UNDER_SCREEN_OPTICAL;
    case AIDL_SENSOR_UNDER_DISPLAY_ULTRASONIC:
        return SENSOR_UNDER_SCREEN_ULTRASONIC;
    default:
        return SENSOR_UNKNOWN;
    }
}

gboolean
fingerprint_aidl_get_sensor_location(const BiomFingerprintAidl* self,
                                     gint32* x, gint32* y, gint32* radius)
{
    if (fingerprint_aidl_get_sensor_type(self) == SENSOR_UNKNOWN || self->sensor_radius <= 0)
        return FALSE;

    *x = self->sensor_x;
    *y = self->sensor_y;
    *radius = self->sensor_radius;
    return TRUE;
}

/* whether an enroll or authenticate waits for a finger on an under-display sensor */
static gboolean
fingerprint_aidl_wants_finger(const BiomFingerprintAidl* self)
{
    return self && self->available && !self->enroll_pending &&
           fingerprint_aidl_get_sensor_type(self) != SENSOR_UNKNOWN;
}

/*
 * PointerContext { int pointerId; float x; float y; float minor; float major;
 *                  float orientation; boolean isAod; long time; long gestureStart; }
 */
static void
fingerprint_aidl_write_pointer_context(const BiomFingerprintAidl* self, GBinderWriter* writer)
{
    GBinderWriter context;

    gbinder_writer_start_parcelable(writer, &context);
    gbinder_writer_append_int32(&context, 0);
    gbinder_writer_append_float(&context, self->finger_x);
    gbinder_writer_append_float(&context, self->finger_y);
    gbinder_writer_append_float(&context, self->finger_minor);
    gbinder_writer_append_float(&context, self->finger_major);
    gbinder_writer_append_float(&context, 0);
    gbinder_writer_append_int32(&context, 0);
    gbinder_writer_append_int64(&context, g_get_monotonic_time() / 1000);
    gbinder_writer_append_int64(&context, self->finger_down_ms);
    gbinder_writer_finish_parcelable(&context);
}

gboolean
fingerprint_aidl_finger_down(BiomFingerprintAidl* self, gint32 x, gint32 y,
                             gfloat minor, gfloat major)
{
    GBinderLocalRequest* req;
    GBinderWriter writer;

    if (!fingerprint_aidl_wants_finger(self))
        return FALSE;

    self->finger_x = (gfloat)x;
    self->finger_y = (gfloat)y;
    self->finger_minor = minor;
    self->finger_major = major;
    self->finger_down_ms = g_get_monotonic_time() / 1000;

    if (self->hal_version >= 2) {
        /* void onPointerDownWithContext(in PointerContext context); */
        req = gbinder_client_new_request2(self->session_client,
                                          SESSION_ON_POINTER_DOWN_WITH_CONTEXT);
        gbinder_local_request_init_writer(req, &writer);
        fingerprint_aidl_write_pointer_context(self, &writer);
        return aidl_call_void(self->session_client, SESSION_ON_POINTER_DOWN_WITH_CONTEXT,
                              req, "ISession::onPointerDownWithContext");
    }

    /* void onPointerDown(in int pointerId, in int x, in int y, in float minor, in float major); */
    req = gbinder_client_new_request2(self->session_client, SESSION_ON_POINTER_DOWN);
    gbinder_local_request_init_writer(req, &writer);
    gbinder_writer_append_int32(&writer, 0);
    gbinder_writer_append_int32(&writer, x);
    gbinder_writer_append_int32(&writer, y);
    gbinder_writer_append_float(&writer, minor);
    gbinder_writer_append_float(&writer, major);
    return aidl_call_void(self->session_client, SESSION_ON_POINTER_DOWN,
                          req, "ISession::onPointerDown");
}

gboolean
fingerprint_aidl_sensor_is_illuminated(BiomFingerprintAidl* self)
{
    GBinderLocalRequest* req;

    /* the HAL only uses it for an optical sensor */
    if (!fingerprint_aidl_wants_finger(self) ||
        fingerprint_aidl_get_sensor_type(self) != SENSOR_UNDER_SCREEN_OPTICAL)
        return FALSE;

    /* void onUiReady(); */
    req = gbinder_client_new_request2(self->session_client, SESSION_ON_UI_READY);
    return aidl_call_void(self->session_client, SESSION_ON_UI_READY, req, "ISession::onUiReady");
}

gboolean
fingerprint_aidl_finger_up(BiomFingerprintAidl* self)
{
    GBinderLocalRequest* req;
    GBinderWriter writer;

    if (!fingerprint_aidl_wants_finger(self))
        return FALSE;

    if (self->hal_version >= 2) {
        /* void onPointerUpWithContext(in PointerContext context); */
        req = gbinder_client_new_request2(self->session_client,
                                          SESSION_ON_POINTER_UP_WITH_CONTEXT);
        gbinder_local_request_init_writer(req, &writer);
        fingerprint_aidl_write_pointer_context(self, &writer);
        return aidl_call_void(self->session_client, SESSION_ON_POINTER_UP_WITH_CONTEXT,
                              req, "ISession::onPointerUpWithContext");
    }

    /* void onPointerUp(in int pointerId); */
    req = gbinder_client_new_request2(self->session_client, SESSION_ON_POINTER_UP);
    gbinder_local_request_init_writer(req, &writer);
    gbinder_writer_append_int32(&writer, 0);
    return aidl_call_void(self->session_client, SESSION_ON_POINTER_UP,
                          req, "ISession::onPointerUp");
}

void
fingerprint_aidl_cleanup(BiomFingerprintAidl* self)
{
    if (!self)
        return;

    self->available = FALSE;

    self->enroll_pending = FALSE;
    fingerprint_aidl_forget_password(self);

    if (self->session_client) {
        /* void close(); */
        GBinderLocalRequest* req = gbinder_client_new_request2(self->session_client,
                                                               SESSION_CLOSE);
        aidl_call_void(self->session_client, SESSION_CLOSE, req, "ISession::close");
    }

    g_clear_pointer(&self->cancel_client, gbinder_client_unref);
    g_clear_pointer(&self->cancel_remote, gbinder_remote_object_unref);
    g_clear_pointer(&self->session_client, gbinder_client_unref);
    g_clear_pointer(&self->session_remote, gbinder_remote_object_unref);
    g_clear_pointer(&self->session_callback, gbinder_local_object_unref);
    g_clear_pointer(&self->gatekeeper, gatekeeper_free);
    g_clear_pointer(&self->fingerprint_client, gbinder_client_unref);
    g_clear_pointer(&self->fingerprint_remote, gbinder_remote_object_unref);
    g_clear_pointer(&self->sm, gbinder_servicemanager_unref);

    g_free(self);
}
