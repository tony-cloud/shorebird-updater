import 'package:shorebird_code_push/src/selection_status.dart';
import 'package:shorebird_code_push/src/shorebird_updater.dart';

/// {@template shorebird_updater_web}
/// The Shorebird web updater.
/// {@endtemplate}
class ShorebirdUpdaterImpl implements ShorebirdUpdater {
  /// {@macro shorebird_updater_web}
  ShorebirdUpdaterImpl() {
    logShorebirdEngineUnavailableMessage();
  }

  @override
  bool get isAvailable => false;

  @override
  Future<Patch?> readCurrentPatch() async => null;

  @override
  Future<Patch?> readNextPatch() async => null;

  @override
  Future<String?> readInstallationId() async => null;

  @override
  Future<VariantSelectionStatus?> readSelectionStatus() async => null;

  /// Installation enrollment requires a native updater.
  Future<String?> beginInstallationEnrollment() async => null;

  /// Installation enrollment requires a native updater.
  Future<bool> completeInstallationEnrollment(
    String bindingReceiptJson,
  ) async =>
      false;

  @override
  Future<void> setDeviceIdOverride(String deviceId) async {}

  @override
  Future<UpdateStatus> checkForUpdate({UpdateTrack? track}) async =>
      UpdateStatus.unavailable;

  @override
  Future<void> update({UpdateTrack? track}) async {}
}
