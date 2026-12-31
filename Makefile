CC ?= gcc

# flags from the environment, used by every target
ENV_CFLAGS := $(CFLAGS)
ENV_LDFLAGS := $(LDFLAGS)

# WITH_FACE=0 builds without the FART backend, face is then reported as not supported
WITH_FACE ?= 1

ifeq ($(WITH_FACE),0)
SOURCES_FACE_BACKEND = src/face_disabled_backend.c
CFLAGS_FACE = -DFACE_DISABLED
LDFLAGS_FACE =
else
SOURCES_FACE_BACKEND = src/face_fart_backend.c \
                       src/face_tensorflow_fart.c
CFLAGS_FACE =
LDFLAGS_FACE = -lfart
endif

CFLAGS = $(ENV_CFLAGS) `pkg-config --cflags gio-2.0 glib-2.0 libgbinder sqlite3` -Iinclude $(CFLAGS_FACE)
LDFLAGS = $(ENV_LDFLAGS) `pkg-config --libs gio-2.0 glib-2.0 libgbinder sqlite3` $(LDFLAGS_FACE) -lcrypto

CFLAGS_SESSION = $(ENV_CFLAGS) `pkg-config --cflags gio-2.0 glib-2.0 gstreamer-1.0` -Iinclude -Iinclude/session
LDFLAGS_SESSION = $(ENV_LDFLAGS) `pkg-config --libs gio-2.0 glib-2.0 gstreamer-1.0`

CFLAGS_FPRINTD = $(ENV_CFLAGS) `pkg-config --cflags gio-2.0 glib-2.0` -Iinclude
LDFLAGS_FPRINTD = $(ENV_LDFLAGS) `pkg-config --libs gio-2.0 glib-2.0`

CFLAGS_PAM = $(ENV_CFLAGS) -fPIC -fno-stack-protector `pkg-config --cflags gio-2.0 glib-2.0` -Iinclude
LDFLAGS_PAM = $(ENV_LDFLAGS) -shared -lpam -lpthread `pkg-config --libs gio-2.0 glib-2.0`

SOURCES = src/biomd.c \
          src/manager.c \
          src/fingerprint.c \
          src/fingerprint_backend.c \
          src/fingerprint_hidl_backend.c \
          src/fingerprint_binder_hidl.c \
          src/fingerprint_aidl_backend.c \
          src/fingerprint_binder_aidl.c \
          src/aidl_util.c \
          src/gatekeeper.c \
          src/gatekeeper_aidl.c \
          src/gatekeeper_hidl.c \
          src/keystore_secret.c \
          src/database.c \
          src/fpd_compat.c \
          src/face.c \
          src/face_backend.c \
          $(SOURCES_FACE_BACKEND)

SOURCES_SESSION = src/session/biomd_session.c \
                  src/session/session_face.c \
                  src/session/session_fingerprint.c \
                  src/session/logind.c

SOURCES_FPRINTD = src/fprintd/fprintd.c
SOURCES_PAM = src/pam/pam_biomd.c

TARGET = biomd
TARGET_CLIENT = client/biomdctl.py
TARGET_SESSION = biomd-session
TARGET_FPRINTD = biomd-fprintd
TARGET_PAM = pam_biomd.so

HEADERS = include/biomd_enums.h

PREFIX ?= /usr
TRIPLET ?= $(shell $(CC) -dumpmachine)

LIBDIR ?= $(PREFIX)/lib/$(TRIPLET)

all: $(TARGET) $(TARGET_SESSION) $(TARGET_FPRINTD) $(TARGET_PAM)

$(TARGET):
	$(CC) $(CFLAGS) $(SOURCES) -o $(TARGET) $(LDFLAGS)

$(TARGET_SESSION):
	$(CC) $(CFLAGS_SESSION) $(SOURCES_SESSION) -o $(TARGET_SESSION) $(LDFLAGS_SESSION)

$(TARGET_FPRINTD):
	$(CC) $(CFLAGS_FPRINTD) $(SOURCES_FPRINTD) -o $(TARGET_FPRINTD) $(LDFLAGS_FPRINTD)

$(TARGET_PAM):
	$(CC) $(CFLAGS_PAM) $(SOURCES_PAM) -o $(TARGET_PAM) $(LDFLAGS_PAM)

TESTS =

# The face backend against a made-up libfart: it needs libfart's headers only.
ifneq ($(WITH_FACE),0)
TEST_FACE_TENSORFLOW_FART = tests/test_face_tensorflow_fart
TESTS += $(TEST_FACE_TENSORFLOW_FART)

$(TEST_FACE_TENSORFLOW_FART): tests/test_face_tensorflow_fart.c src/face_tensorflow_fart.c include/face_tensorflow_fart.h
	$(CC) $(ENV_CFLAGS) `pkg-config --cflags glib-2.0 libcrypto` -Iinclude \
		-o $@ tests/test_face_tensorflow_fart.c $(ENV_LDFLAGS) `pkg-config --libs glib-2.0 libcrypto`
endif

# 77 is a test that could not run here.
check: $(TESTS)
	@for t in $(TESTS); do \
		echo ./$$t; ./$$t; r=$$?; \
		[ $$r -eq 0 ] || [ $$r -eq 77 ] || exit $$r; \
	done

clean:
	rm -f $(TARGET) $(TARGET_SESSION) $(TARGET_FPRINTD) $(TARGET_PAM) $(TESTS)

install: all
	install -d $(DESTDIR)$(PREFIX)/sbin
	install -m 0755 $(TARGET) $(DESTDIR)$(PREFIX)/sbin/

	install -d $(DESTDIR)$(PREFIX)/share/dbus-1/system.d
	install -m 0644 data/io.FuriOS.Biomd.conf $(DESTDIR)$(PREFIX)/share/dbus-1/system.d/

	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(TARGET_CLIENT) $(DESTDIR)$(PREFIX)/bin/biomdctl

	install -d $(DESTDIR)$(PREFIX)/include/biomd
	install -m 0644 $(HEADERS) $(DESTDIR)$(PREFIX)/include/biomd/

	install -d $(DESTDIR)$(PREFIX)/libexec
	install -m 0755 $(TARGET_SESSION) $(DESTDIR)$(PREFIX)/libexec/
	install -m 0755 $(TARGET_FPRINTD) $(DESTDIR)$(PREFIX)/libexec/

	install -d $(DESTDIR)$(PREFIX)/lib/systemd/system/fprintd.service.d
	install -d $(DESTDIR)$(PREFIX)/lib/systemd/user
	install -m 0644 data/10-biomd.conf $(DESTDIR)$(PREFIX)/lib/systemd/system/fprintd.service.d/
	install -m 0644 data/biomd-session.service $(DESTDIR)$(PREFIX)/lib/systemd/user/

	install -d $(DESTDIR)$(LIBDIR)/security
	install -m 0644 $(TARGET_PAM) $(DESTDIR)$(LIBDIR)/security/

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/sbin/$(TARGET)
	rm -f $(DESTDIR)$(PREFIX)/bin/biomdctl
	rm -f $(DESTDIR)$(PREFIX)/share/dbus-1/system.d/io.FuriOS.Biomd.conf
	rm -f $(DESTDIR)$(PREFIX)/libexec/$(TARGET_SESSION)
	rm -f $(DESTDIR)$(PREFIX)/libexec/$(TARGET_FPRINTD)
	rm -f $(DESTDIR)$(LIBDIR)/security/$(TARGET_PAM)
	rm -f $(DESTDIR)$(PREFIX)/lib/systemd/user/biomd-session.service
	rm -f $(DESTDIR)$(PREFIX)/lib/systemd/system/fprintd.service.d/10-biomd.conf
	rm -f $(DESTDIR)$(PREFIX)/include/biomd/biomd_enums.h

.PHONY: all check clean install uninstall
