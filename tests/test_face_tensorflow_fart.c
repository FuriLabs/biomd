/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 Herman van Hazendonk <github.com@herrie.org>
 *
 * face_tensorflow_fart against a libfart that is made up here: when the
 * models are loaded and dropped, and what is said about the enrolled face
 * after a save or a removal that failed. The face data is root's, so this
 * runs as root, or as root of a user namespace of its own.
 */

#define _GNU_SOURCE

#include <glib.h>
#include <glib/gstdio.h>

#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <fart/fart.h>

static gchar *test_data_dir;
static gint remove_fails;

static int
remove_or_fail(const gchar *path)
{
    if (g_atomic_int_get(&remove_fails)) {
        errno = EROFS;
        return -1;
    }

    return remove(path);
}

#define BIOMD_FACE_DATA_DIR test_data_dir
#define FACE_MODELS_IDLE_US (150 * 1000)
#define FACE_MODELS_RETRY_US (400 * 1000)
#undef g_remove
#define g_remove remove_or_fail

#include "../src/face_tensorflow_fart.c"

/* --- libfart --- */

struct FaceAnalysisRecognition {
    int enrolled;
    int progress;
};

static gint fart_creates;       /* fart_create() calls, failed ones too */
static gint fart_live;          /* handles that exist */
static gint fart_create_fails;
static gint fart_export_fails;

/* The frame that finishes an enrollment waits in fart_enroll() for the gate. */
static GMutex gate_lock;
static GCond gate_cond;
static gboolean gate_closed;
static gboolean gate_reached;

FaceAnalysisRecognition *
fart_create(const char *detection_model, const char *recognition_model,
            const char *anti_spoof_model, const char *data_dir, const char *enrollment_json)
{
    g_assert_nonnull(detection_model);
    g_assert_nonnull(recognition_model);
    (void)anti_spoof_model;
    g_assert_null(data_dir);
    g_assert_nonnull(enrollment_json);

    g_atomic_int_inc(&fart_creates);
    if (g_atomic_int_get(&fart_create_fails))
        return NULL;

    FaceAnalysisRecognition *handle = g_new0(FaceAnalysisRecognition, 1);
    handle->enrolled = enrollment_json[0] != '\0';
    g_atomic_int_inc(&fart_live);
    return handle;
}

void
fart_destroy(FaceAnalysisRecognition *handle)
{
    g_assert_nonnull(handle);
    g_free(handle);
    g_atomic_int_add(&fart_live, -1);
}

/* Two frames make an enrollment. */
EnrollmentState
fart_enroll(FaceAnalysisRecognition *handle, const unsigned char *image_data,
            int width, int height, int channels, int *out_progress)
{
    g_assert_nonnull(image_data);
    g_assert_cmpint(width * height * channels, >, 0);

    handle->progress += 50;
    *out_progress = handle->progress;
    if (handle->progress < 100)
        return ENROLLMENT_IN_PROGRESS;

    g_mutex_lock(&gate_lock);
    gate_reached = TRUE;
    g_cond_broadcast(&gate_cond);
    while (gate_closed)
        g_cond_wait(&gate_cond, &gate_lock);
    g_mutex_unlock(&gate_lock);

    handle->enrolled = 1;
    handle->progress = 0;
    return ENROLLMENT_COMPLETE;
}

RecognitionState
fart_recognize(FaceAnalysisRecognition *handle, const unsigned char *image_data,
               int width, int height, int channels)
{
    g_assert_nonnull(image_data);
    g_assert_cmpint(width * height * channels, >, 0);
    return handle->enrolled ? RECOGNITION_RECOGNIZED : RECOGNITION_NOT_ENROLLED;
}

int
fart_is_enrolled(FaceAnalysisRecognition *handle)
{
    return handle->enrolled;
}

char *
fart_export_enrollment_json(FaceAnalysisRecognition *handle)
{
    if (g_atomic_int_get(&fart_export_fails))
        return NULL;

    return strdup(handle->enrolled ? "{\"face\":[1,2,3]}" : "");
}

void
fart_free_string(char *str)
{
    free(str);
}

/* --- fixture --- */

#define FRAME_W 4
#define FRAME_H 4
#define FRAME_C 3

typedef struct {
    gchar *model;
    gchar *frame;
    gint frame_fd;
    BiomFaceTensorflowFart *tf;
} Fixture;

static void
fixture_open(Fixture *f)
{
    f->tf = face_tensorflow_fart_init(f->model, f->model, f->model);
    g_assert_nonnull(f->tf);
}

static void
fixture_set_up(Fixture *f, gconstpointer data)
{
    (void)data;

    test_data_dir = g_dir_make_tmp("biomd-face-XXXXXX", NULL);
    g_assert_nonnull(test_data_dir);

    f->model = g_build_filename(test_data_dir, "model.tflite", NULL);
    g_assert_true(g_file_set_contents(f->model, "model", -1, NULL));

    guint8 pixels[FRAME_W * FRAME_H * FRAME_C];
    memset(pixels, 0x55, sizeof(pixels));
    f->frame = g_build_filename(test_data_dir, "frame.bgr", NULL);
    g_assert_true(g_file_set_contents(f->frame, (const gchar *)pixels, sizeof(pixels), NULL));
    f->frame_fd = open(f->frame, O_RDONLY | O_CLOEXEC);
    g_assert_cmpint(f->frame_fd, >=, 0);

    g_atomic_int_set(&fart_creates, 0);
    g_atomic_int_set(&fart_live, 0);
    g_atomic_int_set(&fart_create_fails, 0);
    g_atomic_int_set(&fart_export_fails, 0);
    g_atomic_int_set(&remove_fails, 0);
    gate_closed = FALSE;
    gate_reached = FALSE;

    fixture_open(f);
}

static void
settle(void)
{
    while (g_main_context_iteration(NULL, FALSE))
        ;
}

static void
fixture_tear_down(Fixture *f, gconstpointer data)
{
    (void)data;

    if (f->tf)
        face_tensorflow_fart_cleanup(f->tf);
    /* What the worker published for the instance that is gone now. */
    g_assert_cmpint(g_atomic_int_get(&fart_live), ==, 0);

    close(f->frame_fd);

    gchar *data_path = g_build_filename(test_data_dir, BIOMD_FACE_DATA_FILE, NULL);
    gchar *key_path = g_build_filename(test_data_dir, BIOMD_FACE_KEY_FILE, NULL);
    remove(data_path);
    remove(key_path);
    remove(f->model);
    remove(f->frame);
    g_assert_cmpint(rmdir(test_data_dir), ==, 0);
    g_free(data_path);
    g_free(key_path);
    g_free(f->model);
    g_free(f->frame);
    g_clear_pointer(&test_data_dir, g_free);
}

static gboolean
data_file_exists(void)
{
    gchar *path = g_build_filename(test_data_dir, BIOMD_FACE_DATA_FILE, NULL);
    const gboolean exists = g_file_test(path, G_FILE_TEST_EXISTS);
    g_free(path);
    return exists;
}

static guint32
last_state(Fixture *f)
{
    g_mutex_lock(&f->tf->state_lock);
    const guint32 state = f->tf->last_state;
    g_mutex_unlock(&f->tf->state_lock);
    return state;
}

/* Runs the main loop, where the worker's answers arrive, until the condition holds. */
#define wait_until(cond)                                                     \
    G_STMT_START {                                                           \
        const gint64 deadline_ = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;\
        while (!(cond)) {                                                    \
            g_assert_cmpint(g_get_monotonic_time(), <, deadline_);           \
            if (!g_main_context_iteration(NULL, FALSE))                      \
                g_usleep(1000);                                              \
        }                                                                    \
    } G_STMT_END

/* The worker took every job and is waiting for the next one. */
static void
wait_idle_worker(Fixture *f)
{
    wait_until(g_async_queue_length(f->tf->queue) < 0);
    settle();
}

static void
submit(Fixture *f)
{
    guint32 state = 0;

    g_assert_true(face_tensorflow_fart_submit_frame(f->tf, f->frame_fd, FRAME_W, FRAME_H, FRAME_C,
                                                    (guint32)FACE_FRAME_FORMAT_BGR, &state));
}

static void
submit_and_wait_for(Fixture *f, guint32 state)
{
    submit(f);
    wait_until(last_state(f) == state);
}

static void
enroll(Fixture *f)
{
    g_assert_true(face_tensorflow_fart_start_enroll(f->tf));
    submit_and_wait_for(f, (guint32)ENROLLMENT_IN_PROGRESS);
    wait_until(face_tensorflow_fart_get_enrollment_progress(f->tf) == 50);
    submit_and_wait_for(f, (guint32)ENROLLMENT_COMPLETE);
    g_assert_true(face_tensorflow_fart_is_enrolled(f->tf));
    g_assert_true(data_file_exists());
}

/* --- tests --- */

static void
test_init_loads_nothing(Fixture *f, gconstpointer data)
{
    (void)data;

    g_assert_true(face_tensorflow_fart_is_available(f->tf));
    g_assert_true(face_tensorflow_fart_setup(f->tf));
    g_assert_false(face_tensorflow_fart_is_enrolled(f->tf));
    g_usleep(2 * FACE_MODELS_IDLE_US);
    g_assert_cmpint(g_atomic_int_get(&fart_creates), ==, 0);
}

static void
test_init_needs_the_models(Fixture *f, gconstpointer data)
{
    (void)data;

    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "Face models are not readable");
    g_assert_null(face_tensorflow_fart_init("/nonexistent/model.tflite", f->model, NULL));
    g_test_assert_expected_messages();

    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "Face models are not readable");
    g_assert_null(face_tensorflow_fart_init(f->model, f->model, "/nonexistent/model.tflite"));
    g_test_assert_expected_messages();
}

static void
test_enroll_unload_recognize(Fixture *f, gconstpointer data)
{
    (void)data;

    /* The times a device is measured by. */
    g_test_expect_message(NULL, G_LOG_LEVEL_MESSAGE, "Loaded the face models in * ms, resident * MB");
    g_test_expect_message(NULL, G_LOG_LEVEL_MESSAGE, "First ENROLL frame answered * ms after the operation started*");
    g_test_expect_message(NULL, G_LOG_LEVEL_MESSAGE, "Unloaded the idle face models in * ms, resident * MB");
    g_test_expect_message(NULL, G_LOG_LEVEL_MESSAGE, "Loaded the face models in * ms, resident * MB");
    g_test_expect_message(NULL, G_LOG_LEVEL_MESSAGE, "First RECOGNIZE frame answered * ms after the operation started*");
    g_test_expect_message(NULL, G_LOG_LEVEL_MESSAGE, "Unloaded the idle face models in * ms, resident * MB");

    /* Loaded for the operation, before its first frame. */
    g_assert_true(face_tensorflow_fart_start_enroll(f->tf));
    wait_until(g_atomic_int_get(&fart_live) == 1);
    g_assert_cmpint(g_atomic_int_get(&fart_creates), ==, 1);

    enroll(f);
    g_assert_cmpint(g_atomic_int_get(&fart_creates), ==, 1);

    /* Dropped when no frame comes, and the face is still known. */
    wait_until(g_atomic_int_get(&fart_live) == 0);
    g_assert_true(face_tensorflow_fart_is_enrolled(f->tf));

    /* Loaded again, with the saved face. */
    g_assert_true(face_tensorflow_fart_start_recognize(f->tf));
    g_assert_cmpuint(face_tensorflow_fart_get_mode(f->tf), ==, TF_FART_MODE_RECOGNIZE);
    wait_until(g_atomic_int_get(&fart_live) == 1);
    submit_and_wait_for(f, (guint32)RECOGNITION_RECOGNIZED);
    g_assert_cmpint(g_atomic_int_get(&fart_creates), ==, 2);

    g_assert_true(face_tensorflow_fart_cancel(f->tf));
    wait_until(g_atomic_int_get(&fart_live) == 0);
    /* The worker says so after it dropped them. */
    wait_idle_worker(f);
    g_test_assert_expected_messages();
}

static void
test_reopen(Fixture *f, gconstpointer data)
{
    (void)data;

    enroll(f);

    /* Closed with the models loaded and opened again in the same process. */
    face_tensorflow_fart_cleanup(f->tf);
    g_assert_cmpint(g_atomic_int_get(&fart_live), ==, 0);
    settle();
    fixture_open(f);

    /* The saved face is known without the models. */
    g_assert_true(face_tensorflow_fart_is_enrolled(f->tf));
    g_assert_cmpint(g_atomic_int_get(&fart_creates), ==, 1);

    g_assert_true(face_tensorflow_fart_start_recognize(f->tf));
    submit_and_wait_for(f, (guint32)RECOGNITION_RECOGNIZED);

    /* Closed with an answer of the worker that the main loop did not run yet. */
    submit(f);
    while (g_async_queue_length(f->tf->queue) >= 0)
        g_usleep(1000);
    face_tensorflow_fart_cleanup(f->tf);
    settle();
    fixture_open(f);

    /* Closed in the middle of an operation, with frames waiting. */
    g_assert_true(face_tensorflow_fart_start_recognize(f->tf));
    submit(f);
    submit(f);
    face_tensorflow_fart_cleanup(f->tf);
    f->tf = NULL;
    settle();
}

static void
test_half_enrollment_keeps_the_models(Fixture *f, gconstpointer data)
{
    (void)data;

    g_assert_true(face_tensorflow_fart_start_enroll(f->tf));
    submit_and_wait_for(f, (guint32)ENROLLMENT_IN_PROGRESS);
    wait_until(face_tensorflow_fart_get_enrollment_progress(f->tf) == 50);

    /* It is in the handle only. */
    g_usleep(3 * FACE_MODELS_IDLE_US);
    g_assert_cmpint(g_atomic_int_get(&fart_live), ==, 1);

    /* Given up: nothing to keep. */
    g_assert_true(face_tensorflow_fart_cancel(f->tf));
    wait_until(g_atomic_int_get(&fart_live) == 0);
    g_assert_false(face_tensorflow_fart_is_enrolled(f->tf));
    g_assert_false(data_file_exists());
}

static void
test_recognize_without_a_face_loads_nothing(Fixture *f, gconstpointer data)
{
    (void)data;

    g_assert_true(face_tensorflow_fart_start_recognize(f->tf));
    submit_and_wait_for(f, (guint32)RECOGNITION_NOT_ENROLLED);
    wait_idle_worker(f);
    g_assert_cmpint(g_atomic_int_get(&fart_creates), ==, 0);
    g_assert_false(face_tensorflow_fart_is_enrolled(f->tf));
}

static void
test_bad_frame_says_nothing_about_the_face(Fixture *f, gconstpointer data)
{
    (void)data;
    guint32 state = 0;

    enroll(f);
    g_assert_true(face_tensorflow_fart_start_recognize(f->tf));

    /* Not BGR, and one that is larger than its file. */
    g_assert_true(face_tensorflow_fart_submit_frame(f->tf, f->frame_fd, FRAME_W, FRAME_H, FRAME_C,
                                                    (guint32)FACE_FRAME_FORMAT_GRAY, &state));
    g_assert_true(face_tensorflow_fart_submit_frame(f->tf, f->frame_fd, 64, 64, FRAME_C,
                                                    (guint32)FACE_FRAME_FORMAT_BGR, &state));
    wait_idle_worker(f);
    g_assert_cmpuint(last_state(f), ==, RECOGNITION_FAIL);
    g_assert_true(face_tensorflow_fart_is_enrolled(f->tf));

    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "Invalid frame parameters*");
    g_assert_false(face_tensorflow_fart_submit_frame(f->tf, -1, FRAME_W, FRAME_H, FRAME_C,
                                                     (guint32)FACE_FRAME_FORMAT_BGR, &state));
    g_test_assert_expected_messages();
}

static void
test_remove(Fixture *f, gconstpointer data)
{
    (void)data;

    enroll(f);
    g_assert_cmpint(g_atomic_int_get(&fart_live), ==, 1);

    g_assert_true(face_tensorflow_fart_remove_face_data(f->tf));
    g_assert_false(face_tensorflow_fart_is_enrolled(f->tf));
    g_assert_false(data_file_exists());
    g_assert_cmpint(g_atomic_int_get(&fart_live), ==, 0);
    settle();
    g_assert_false(face_tensorflow_fart_is_enrolled(f->tf));

    g_assert_true(face_tensorflow_fart_start_recognize(f->tf));
    submit_and_wait_for(f, (guint32)RECOGNITION_NOT_ENROLLED);

    /* Nothing to remove is not an error. */
    g_assert_true(face_tensorflow_fart_remove_face_data(f->tf));
}

static gpointer
open_the_gate_soon(gpointer data)
{
    (void)data;

    /* By now the main thread waits in face_tensorflow_fart_remove_face_data(). */
    g_usleep(100 * 1000);
    g_mutex_lock(&gate_lock);
    gate_closed = FALSE;
    g_cond_broadcast(&gate_cond);
    g_mutex_unlock(&gate_lock);
    return NULL;
}

static void
test_remove_while_the_enrollment_finishes(Fixture *f, gconstpointer data)
{
    (void)data;

    g_assert_true(face_tensorflow_fart_start_enroll(f->tf));
    submit_and_wait_for(f, (guint32)ENROLLMENT_IN_PROGRESS);
    wait_until(face_tensorflow_fart_get_enrollment_progress(f->tf) == 50);

    g_mutex_lock(&gate_lock);
    gate_closed = TRUE;
    gate_reached = FALSE;
    g_mutex_unlock(&gate_lock);

    /* The worker is in the frame that completes it and has not saved yet. */
    submit(f);
    g_mutex_lock(&gate_lock);
    while (!gate_reached)
        g_cond_wait(&gate_cond, &gate_lock);
    g_mutex_unlock(&gate_lock);

    GThread *opener = g_thread_new("gate", open_the_gate_soon, NULL);
    g_assert_true(face_tensorflow_fart_remove_face_data(f->tf));
    g_thread_join(opener);

    /* Removed is removed: the face that was saved meanwhile is gone too. */
    wait_idle_worker(f);
    g_assert_false(data_file_exists());
    g_assert_false(face_tensorflow_fart_is_enrolled(f->tf));
    g_assert_cmpint(g_atomic_int_get(&fart_live), ==, 0);

    g_assert_true(face_tensorflow_fart_start_recognize(f->tf));
    submit_and_wait_for(f, (guint32)RECOGNITION_NOT_ENROLLED);
}

static void
test_remove_that_fails(Fixture *f, gconstpointer data)
{
    (void)data;

    enroll(f);

    g_atomic_int_set(&remove_fails, 1);
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "Failed to remove encrypted face data file*");
    g_assert_false(face_tensorflow_fart_remove_face_data(f->tf));
    g_test_assert_expected_messages();
    g_atomic_int_set(&remove_fails, 0);

    /* The face is still there, so it is said to be, and it can be removed again. */
    g_assert_true(face_tensorflow_fart_is_enrolled(f->tf));
    settle();
    g_assert_true(face_tensorflow_fart_is_enrolled(f->tf));
    g_assert_true(data_file_exists());

    g_assert_true(face_tensorflow_fart_start_recognize(f->tf));
    submit_and_wait_for(f, (guint32)RECOGNITION_RECOGNIZED);

    g_assert_true(face_tensorflow_fart_remove_face_data(f->tf));
    g_assert_false(face_tensorflow_fart_is_enrolled(f->tf));
    g_assert_false(data_file_exists());
}

static void
test_save_that_fails(Fixture *f, gconstpointer data)
{
    (void)data;

    g_assert_true(face_tensorflow_fart_start_enroll(f->tf));
    submit_and_wait_for(f, (guint32)ENROLLMENT_IN_PROGRESS);
    wait_until(face_tensorflow_fart_get_enrollment_progress(f->tf) == 50);
    wait_idle_worker(f);

    g_atomic_int_set(&fart_export_fails, 1);
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "Failed to export enrollment JSON from libfart");
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "Enrollment completed but encrypted save failed");
    submit_and_wait_for(f, (guint32)ENROLLMENT_SAVE_FAILED);
    g_test_assert_expected_messages();
    g_atomic_int_set(&fart_export_fails, 0);

    /* The face that was not saved does not unlock for a while either. */
    g_assert_cmpint(g_atomic_int_get(&fart_live), ==, 0);
    g_assert_false(face_tensorflow_fart_is_enrolled(f->tf));
    g_assert_false(data_file_exists());

    g_assert_true(face_tensorflow_fart_start_recognize(f->tf));
    submit_and_wait_for(f, (guint32)RECOGNITION_NOT_ENROLLED);
    wait_idle_worker(f);
    g_assert_false(face_tensorflow_fart_is_enrolled(f->tf));
}

static void
test_save_that_fails_keeps_the_earlier_face(Fixture *f, gconstpointer data)
{
    (void)data;

    enroll(f);

    g_assert_true(face_tensorflow_fart_start_enroll(f->tf));
    submit_and_wait_for(f, (guint32)ENROLLMENT_IN_PROGRESS);
    wait_until(face_tensorflow_fart_get_enrollment_progress(f->tf) == 50);
    wait_idle_worker(f);

    g_atomic_int_set(&fart_export_fails, 1);
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "Failed to export enrollment JSON from libfart");
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "Enrollment completed but encrypted save failed");
    submit_and_wait_for(f, (guint32)ENROLLMENT_SAVE_FAILED);
    g_test_assert_expected_messages();
    g_atomic_int_set(&fart_export_fails, 0);

    /* What is saved is the first one. */
    g_assert_true(face_tensorflow_fart_is_enrolled(f->tf));
    g_assert_true(face_tensorflow_fart_start_recognize(f->tf));
    submit_and_wait_for(f, (guint32)RECOGNITION_RECOGNIZED);
}

static void
test_models_that_do_not_load(Fixture *f, gconstpointer data)
{
    (void)data;

    g_atomic_int_set(&fart_create_fails, 1);
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "Failed to create libfart handle*");

    /* Tried once for the operation, not for each of its frames. */
    g_assert_true(face_tensorflow_fart_start_enroll(f->tf));
    submit(f);
    submit(f);
    submit(f);
    wait_idle_worker(f);
    g_test_assert_expected_messages();
    g_assert_cmpint(g_atomic_int_get(&fart_creates), ==, 1);
    g_assert_cmpuint(last_state(f), ==, RECOGNITION_FAIL);
    g_assert_false(face_tensorflow_fart_is_enrolled(f->tf));

    /* Again after a while. */
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "Failed to create libfart handle*");
    g_usleep(FACE_MODELS_RETRY_US + 50 * 1000);
    submit(f);
    submit(f);
    wait_idle_worker(f);
    g_test_assert_expected_messages();
    g_assert_cmpint(g_atomic_int_get(&fart_creates), ==, 2);

    /* And at once for a new operation. */
    g_atomic_int_set(&fart_create_fails, 0);
    g_assert_true(face_tensorflow_fart_start_enroll(f->tf));
    wait_until(g_atomic_int_get(&fart_live) == 1);
    g_assert_cmpint(g_atomic_int_get(&fart_creates), ==, 3);
    submit_and_wait_for(f, (guint32)ENROLLMENT_IN_PROGRESS);
    wait_until(face_tensorflow_fart_get_enrollment_progress(f->tf) == 50);
    g_assert_true(face_tensorflow_fart_cancel(f->tf));
}

/* The face data has to be root's. */
static gboolean
become_root(void)
{
    if (geteuid() == 0)
        return TRUE;

    const uid_t uid = geteuid();
    const gid_t gid = getegid();

    if (unshare(CLONE_NEWUSER) != 0)
        return FALSE;

    gchar *uid_map = g_strdup_printf("0 %u 1\n", (unsigned)uid);
    gchar *gid_map = g_strdup_printf("0 %u 1\n", (unsigned)gid);
    const gboolean ok = g_file_set_contents_full("/proc/self/setgroups", "deny", -1,
                                                 G_FILE_SET_CONTENTS_NONE, 0644, NULL) &&
        g_file_set_contents_full("/proc/self/uid_map", uid_map, -1, G_FILE_SET_CONTENTS_NONE, 0644, NULL) &&
        g_file_set_contents_full("/proc/self/gid_map", gid_map, -1, G_FILE_SET_CONTENTS_NONE, 0644, NULL);

    g_free(uid_map);
    g_free(gid_map);
    return ok && geteuid() == 0;
}

#define ADD(name, func) \
    g_test_add("/face-tensorflow-fart/" name, Fixture, NULL, fixture_set_up, func, fixture_tear_down)

int
main(int argc, char **argv)
{
    if (!become_root()) {
        fprintf(stderr, "test_face_tensorflow_fart: needs root or a user namespace, skipped\n");
        return 77;
    }

    g_test_init(&argc, &argv, NULL);

    ADD("init-loads-nothing", test_init_loads_nothing);
    ADD("init-needs-the-models", test_init_needs_the_models);
    ADD("enroll-unload-recognize", test_enroll_unload_recognize);
    ADD("reopen", test_reopen);
    ADD("half-enrollment-keeps-the-models", test_half_enrollment_keeps_the_models);
    ADD("recognize-without-a-face-loads-nothing", test_recognize_without_a_face_loads_nothing);
    ADD("bad-frame-says-nothing-about-the-face", test_bad_frame_says_nothing_about_the_face);
    ADD("remove", test_remove);
    ADD("remove-while-the-enrollment-finishes", test_remove_while_the_enrollment_finishes);
    ADD("remove-that-fails", test_remove_that_fails);
    ADD("save-that-fails", test_save_that_fails);
    ADD("save-that-fails-keeps-the-earlier-face", test_save_that_fails_keeps_the_earlier_face);
    ADD("models-that-do-not-load", test_models_that_do_not_load);

    return g_test_run();
}
