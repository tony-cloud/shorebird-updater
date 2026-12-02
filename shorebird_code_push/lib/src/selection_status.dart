/// A process-pinned or accepted variant authorization identity.
///
/// Epochs order authorization; patch numbers only identify immutable content.
/// These values are routing/status information and do not grant entitlement.
class VariantSelection {
  /// Creates a variant selection identity.
  const VariantSelection({
    required this.epoch,
    required this.digest,
    required this.variantId,
    required this.licenseType,
    required this.patchNumber,
    this.generation,
  });

  /// Parses an updater status identity without losing counter precision.
  factory VariantSelection.fromJson(
    Map<String, dynamic> json, {
    bool requireGeneration = false,
  }) {
    final epoch = _counter(json['epoch'], 'epoch');
    final generation =
        requireGeneration ? _counter(json['generation'], 'generation') : null;
    if (generation == BigInt.zero && epoch != BigInt.zero) {
      throw const FormatException('Missing authority generation');
    }
    final digest = json['digest'] as String?;
    if ((epoch == BigInt.zero) != (digest == null) ||
        (digest != null && !RegExp(r'^[a-f0-9]{64}$').hasMatch(digest))) {
      throw const FormatException('Invalid selection digest');
    }
    return VariantSelection(
      epoch: epoch,
      digest: digest,
      variantId: json['variant_id'] as String,
      licenseType: json['license_type'] as String,
      patchNumber: _patchNumber(json['patch_number']),
      generation: generation,
    );
  }

  /// Accepted epoch, or zero when no authorization is available.
  final BigInt epoch;

  /// Root-authorized generation, zero before a v3 head is learned.
  ///
  /// Older protocol-2 engines omit this field.
  final BigInt? generation;

  /// Stable authorization digest, or null with epoch zero.
  final String? digest;

  /// Effective variant for current content, or the accepted grant's variant.
  final String variantId;

  /// Effective license for current content, or the accepted grant's license.
  final String licenseType;

  /// Immutable content number; null means bundled free base.
  final int? patchNumber;
}

/// The effective content selected for the next cold launch.
class VariantActivation {
  /// Creates a next-launch activation status.
  const VariantActivation({
    required this.variantId,
    required this.licenseType,
    required this.patchNumber,
    required this.reason,
    this.authorization,
  });

  /// Parses an updater activation status.
  factory VariantActivation.fromJson(
    Map<String, dynamic> json, {
    bool requireGeneration = false,
  }) =>
      VariantActivation(
        variantId: json['variant_id'] as String,
        licenseType: json['license_type'] as String,
        patchNumber: _patchNumber(json['patch_number']),
        reason: json['reason'] as String,
        authorization: requireGeneration
            ? VariantSelection.fromJson(json, requireGeneration: true)
            : null,
      );

  /// Effective next-launch variant, including free when falling back to base.
  final String variantId;

  /// Effective next-launch license.
  final String licenseType;

  /// Next content number, or null for bundled base.
  final int? patchNumber;

  /// One of ready, selected_base, expired, not_yet_valid,
  /// content_unavailable, key_unavailable, quarantined, or no_authorization.
  /// Readiness still requires successful key resolution at cold launch.
  final String reason;

  /// Protocol-3 authorization for this next-launch decision.
  final VariantSelection? authorization;
}

/// An atomic snapshot of running, accepted and next-launch variant state.
class VariantSelectionStatus {
  /// Creates a selection status snapshot.
  const VariantSelectionStatus({
    required this.current,
    required this.accepted,
    required this.nextBoot,
    required this.restartRequired,
    this.version = 2,
  });

  /// Parses a protocol-2 or protocol-3 status snapshot.
  factory VariantSelectionStatus.fromJson(Map<String, dynamic> json) {
    final version = json['version'];
    if (version is! int || (version != 2 && version != 3)) {
      throw const FormatException('Unsupported selection status version');
    }
    final v3 = version == 3;
    final current = VariantSelection.fromJson(
      json['current'] as Map<String, dynamic>,
      requireGeneration: v3,
    );
    final accepted = VariantSelection.fromJson(
      json['accepted'] as Map<String, dynamic>,
      requireGeneration: v3,
    );
    final nextBoot = VariantActivation.fromJson(
      json['next_boot'] as Map<String, dynamic>,
      requireGeneration: v3,
    );
    final reportedRestart = json['restart_required'] as bool;
    return VariantSelectionStatus(
      current: current,
      accepted: accepted,
      nextBoot: nextBoot,
      version: version,
      restartRequired: v3
          ? current.generation != accepted.generation ||
              current.epoch != accepted.epoch ||
              current.digest != accepted.digest ||
              current.patchNumber != nextBoot.patchNumber
          : reportedRestart,
    );
  }

  /// Selection status format version.
  final int version;

  /// Authorization/content frozen for this process, including later engines.
  final VariantSelection current;

  /// Latest accepted grant; expiry or missing keys do not lower its epoch.
  final VariantSelection accepted;

  /// Effective next cold-launch content after lease/cache checks.
  final VariantActivation nextBoot;

  /// Whether the process must restart to adopt the accepted authorization or
  /// effective content. Can be true when both content numbers are identical.
  final bool restartRequired;
}

BigInt _counter(Object? value, String name) {
  if (value is! String ||
      value.length > 19 ||
      !RegExp(r'^(0|[1-9][0-9]*)$').hasMatch(value)) {
    throw FormatException('Invalid selection $name');
  }
  final number = BigInt.parse(value);
  if (number > BigInt.parse('9223372036854775807')) {
    throw FormatException('Invalid selection $name');
  }
  return number;
}

int? _patchNumber(Object? value) {
  if (value == null) return null;
  final text = value as String;
  final number = int.parse(text);
  if (!RegExp(r'^[1-9][0-9]*$').hasMatch(text) || number > 2147483647) {
    throw const FormatException('Invalid selection content number');
  }
  return number;
}
