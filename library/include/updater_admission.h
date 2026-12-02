#ifndef updater_admission_h
#define updater_admission_h

/* Generated private engine bridge. */

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include "updater_engine.h"
#if defined(_WIN32)
#define SHOREBIRD_PRIVATE
#else
#define SHOREBIRD_PRIVATE __attribute__((visibility("hidden")))
#endif


typedef enum ShorebirdAdmissionResult {
  ShorebirdAdmissionAdmitted,
  ShorebirdAdmissionIntegrityRefused,
  ShorebirdAdmissionConfigurationRefused,
  ShorebirdAdmissionIncompatible,
} ShorebirdAdmissionResult;

typedef struct ShorebirdPathBytes {
  const uint8_t *bytes;
  uintptr_t length;
} ShorebirdPathBytes;

typedef struct ShorebirdMacOSResourceLocator {
  struct ShorebirdPathBytes owner_bundle;
  struct ShorebirdPathBytes selected_executable;
  struct ShorebirdPathBytes yaml_path;
} ShorebirdMacOSResourceLocator;

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * Inspect accepted provider registration without invoking the host.
 */
SHOREBIRD_PRIVATE bool shorebird_has_installation_key_provider_v3(void);

/**
 * Resolve an interpreter key for the exact mapped artifact of a prepared token.
 *
 * # Safety
 * Non-null inputs must point to the indicated readable bytes. A non-null
 * output with capacity 32 must point to a separate writable 32-byte buffer.
 */
SHOREBIRD_PRIVATE
bool shorebird_resolve_interpreter_key_v3(uint64_t selection_id,
                                          const uint8_t *artifact_sha256,
                                          uintptr_t digest_length,
                                          const uint8_t *key_id,
                                          uintptr_t key_id_length,
                                          uint8_t *out,
                                          uintptr_t capacity);

SHOREBIRD_PRIVATE enum ShorebirdAdmissionResult shorebird_last_admission_result(void);

SHOREBIRD_PRIVATE const char *shorebird_last_admission_status(void);

SHOREBIRD_PRIVATE
enum ShorebirdAdmissionResult shorebird_admit_installed_yaml(const uint8_t *bytes,
                                                             uintptr_t length,
                                                             const char *engine_profile,
                                                             const struct ShorebirdMacOSResourceLocator *locator);

SHOREBIRD_PRIVATE bool shorebird_dynamic_operation_allowed(void);

/**
 * Allows staging a packaged baseline during initialization. It grants no patch or key operation.
 */
SHOREBIRD_PRIVATE bool shorebird_admission_open(void);

SHOREBIRD_PRIVATE void shorebird_record_configuration_refusal(void);

SHOREBIRD_PRIVATE
bool shorebird_commit_load_source(bool bundled_base,
                                  const uint8_t *identity,
                                  uintptr_t length,
                                  bool independently_proven_base);

/**
 * Revalidate the engine's immutable interpreter payload before opening its key.
 */
SHOREBIRD_PRIVATE bool shorebird_validate_patch_source(const uint8_t *identity, uintptr_t length);

/**
 * Retire a staged v1 payload rejected by the interpreter before commitment.
 */
SHOREBIRD_PRIVATE bool shorebird_reject_staged_patch(const uint8_t *identity, uintptr_t length);

SHOREBIRD_PRIVATE bool shorebird_bind_bundled_base(const uint8_t *identity, uintptr_t length);

SHOREBIRD_PRIVATE bool shorebird_bind_android_signers(const uint8_t *digests, uintptr_t count);

SHOREBIRD_PRIVATE
bool shorebird_bind_linux_install_paths(const char *packaged_yaml,
                                        const char *original_aot,
                                        const char *scope,
                                        const char *interpreter_base);

SHOREBIRD_PRIVATE int32_t shorebird_open_linux_bundled_base(void);

/**
 * Return a new reader on the exact protected original held by this configuration.
 */
SHOREBIRD_PRIVATE int32_t shorebird_open_admitted_linux_base(void);

/**
 * Initializes a signed packaged application host with an attempt-local readiness probe.
 * A ready probe writes the host/baseline fingerprint and returns 1. Ordinary
 * unavailability returns 0. A package identity mismatch returns -1 and an
 * unavailable signing authority returns -2. Both integrity failures latch.
 */
SHOREBIRD_PRIVATE
bool shorebird_init_with_host(const AppParameters *parameters,
                              FileCallbacks base_callbacks,
                              const char *compiled_yaml,
                              const ShorebirdEngineOptions *options,
                              const char *scope,
                              FileCallbacks release_baseline_callbacks,
                              int32_t (*establish)(void*, uint8_t*),
                              void *context,
                              const struct ShorebirdMacOSResourceLocator *locator);

/**
 * Uses the protocol-3 signed package and the attempt-local host probe.
 */
SHOREBIRD_PRIVATE
bool shorebird_init_selection_v3_with_host(const AppParameters *parameters,
                                           FileCallbacks base_callbacks,
                                           const char *compiled_yaml,
                                           const ShorebirdEngineOptions *options,
                                           const char *scope,
                                           FileCallbacks release_baseline_callbacks,
                                           int32_t (*establish)(void*, uint8_t*),
                                           void *context,
                                           const struct ShorebirdMacOSResourceLocator *locator);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* updater_admission_h */
