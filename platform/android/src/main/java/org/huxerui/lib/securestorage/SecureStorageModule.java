package org.huxerui.lib.securestorage;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Context;
import android.content.ContextWrapper;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.UserNotAuthenticatedException;

import androidx.annotation.NonNull;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.FragmentActivity;

import org.huxerui.HuxerUIPlatformChannel;
import org.huxerui.HuxerUIPlatformModule;
import org.huxerui.HuxerUIView;
import org.huxerui.PlatformPayload;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

public final class SecureStorageModule implements HuxerUIPlatformModule {
    public static final class AppFactory implements HuxerUIPlatformModule.Factory {
        @Override
        public HuxerUIPlatformModule create(Context context, PlatformPayload options,
                HuxerUIPlatformChannel.Events events) {
            return new SecureStorageModule(context, null);
        }
    }

    public static final class WindowFactory implements HuxerUIPlatformModule.WindowFactory {
        @Override
        public HuxerUIPlatformModule create(HuxerUIView view, PlatformPayload options,
                HuxerUIPlatformChannel.Events events) {
            return new SecureStorageModule(view.getContext(), activityFor(view.getContext()));
        }
    }

    // Enum ordinals mirrored from <huxerui/securestorage.h>
    private static final int ACC_WHEN_UNLOCKED = 0;
    private static final int ACC_AFTER_FIRST_UNLOCK = 1;
    private static final int ACC_WHEN_PASSCODE_SET = 2;

    private static final int VER_NONE = 0;
    private static final int VER_BIOMETRY_OR_DEVICE = 1;
    private static final int VER_BIOMETRY_ONLY = 2;
    private static final int VER_BIOMETRY_CURRENT_SET = 3;

    private static final int STORAGE_AVAIL_AVAILABLE = 0;
    private static final int STORAGE_AVAIL_UNAVAILABLE = 2;

    private static final int BINDING_NONE = 0;
    private static final int BINDING_HARDWARE = 2;

    private static final int BIO_AVAIL_AVAILABLE = 0;
    private static final int BIO_AVAIL_NO_HARDWARE = 1;
    private static final int BIO_AVAIL_NOT_ENROLLED = 2;
    private static final int BIO_AVAIL_PASSCODE_NOT_SET = 3;
    private static final int BIO_AVAIL_DISABLED = 4;

    private static final int BIO_KIND_UNKNOWN = 3;

    private static final int AUTH_MODE_BIOMETRY_OR_DEVICE = 0;
    private static final int AUTH_MODE_BIOMETRY_ONLY = 1;

    private static final int AUTH_METHOD_BIOMETRY = 0;
    private static final int AUTH_METHOD_DEVICE = 1;
    private static final int AUTH_METHOD_UNKNOWN = 2;

    private static final int MAX_VALUE_BYTES = 64 * 1024;
    private static final int ENTRY_FORMAT_VERSION = 1;
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String RSA_OAEP_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final OAEPParameterSpec RSA_OAEP_SPEC =
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT);

    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor();
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Context appContext;
    private final Activity activity;

    private SecureStorageModule(Context context, Activity activity) {
        this.appContext = context.getApplicationContext();
        this.activity = activity;
    }

    private static Activity activityFor(Context context) {
        Context current = context;
        while (current instanceof ContextWrapper) {
            if (current instanceof Activity) {
                return (Activity) current;
            }
            current = ((ContextWrapper) current).getBaseContext();
        }
        return null;
    }

    @Override
    public HuxerUIPlatformChannel.Cancellation invoke(String method, PlatformPayload input,
            HuxerUIPlatformChannel.Result result) {
        try {
            switch (method) {
                case "queryStorageCapabilities":
                    WORKER.execute(() -> handleQueryStorageCapabilities(result));
                    return null;
                case "write":
                    WORKER.execute(() -> handleWrite(input.fields(), result));
                    return null;
                case "read":
                    return handleRead(input.fields(), result);
                case "contains":
                    WORKER.execute(() -> handleContains(input.fields(), result));
                    return null;
                case "delete":
                    WORKER.execute(() -> handleDelete(input.fields(), result));
                    return null;
                case "listKeys":
                    WORKER.execute(() -> handleListKeys(input.fields(), result));
                    return null;
                case "clear":
                    WORKER.execute(() -> handleClear(input.fields(), result));
                    return null;
                case "queryBiometricCapabilities":
                    WORKER.execute(() -> handleQueryBiometricCapabilities(result));
                    return null;
                case "authenticate":
                    return handleAuthenticate(input.fields(), result);
                default:
                    result.fail("ss/unsupported", "Unknown SecureStorage method: " + method,
                            PlatformPayload.nullValue());
                    return null;
            }
        } catch (RuntimeException error) {
            result.fail("ss/platform_failure", safeMessage(error, "Android SecureStorage invocation failed"),
                    PlatformPayload.nullValue());
            return null;
        }
    }

    @Override
    public void dispose() {
        // Nothing persistent retained per channel instance.
    }

    // =========================================================================
    // Capability Queries
    // =========================================================================

    private void handleQueryStorageCapabilities(HuxerUIPlatformChannel.Result result) {
        try {
            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);

            Map<String, PlatformPayload> out = new HashMap<>();
            out.put("availability", PlatformPayload.int64(STORAGE_AVAIL_AVAILABLE));
            out.put("maxValueBytes", PlatformPayload.int64(MAX_VALUE_BYTES));
            out.put("canListKeys", PlatformPayload.booleanValue(true));

            Boolean hw = probeHardwareBacked(ks);
            if (hw != null) {
                out.put("hardwareBacked", PlatformPayload.booleanValue(hw));
            }

            List<PlatformPayload> accessibilities = new ArrayList<>();
            accessibilities.add(PlatformPayload.int64(ACC_WHEN_UNLOCKED));
            accessibilities.add(PlatformPayload.int64(ACC_AFTER_FIRST_UNLOCK));
            accessibilities.add(PlatformPayload.int64(ACC_WHEN_PASSCODE_SET));
            out.put("supportedAccessibilities", PlatformPayload.list(accessibilities));

            List<PlatformPayload> verifications = new ArrayList<>();
            verifications.add(PlatformPayload.int64(VER_NONE));
            int bioStatus = queryStrongBiometricAvailability();
            boolean deviceSecure = isDeviceSecure();
            boolean hasStrongBiometric = (bioStatus == BIO_AVAIL_AVAILABLE);
            if (hasStrongBiometric || deviceSecure) {
                verifications.add(PlatformPayload.int64(VER_BIOMETRY_OR_DEVICE));
            }
            if (hasStrongBiometric) {
                verifications.add(PlatformPayload.int64(VER_BIOMETRY_ONLY));
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    verifications.add(PlatformPayload.int64(VER_BIOMETRY_CURRENT_SET));
                }
            }
            out.put("supportedVerifications", PlatformPayload.list(verifications));
            out.put("biometricBinding", PlatformPayload.int64(
                    (hasStrongBiometric || deviceSecure) ? BINDING_HARDWARE : BINDING_NONE));

            result.complete(PlatformPayload.object(out));
        } catch (Exception error) {
            Map<String, PlatformPayload> out = new HashMap<>();
            out.put("availability", PlatformPayload.int64(STORAGE_AVAIL_UNAVAILABLE));
            out.put("maxValueBytes", PlatformPayload.int64(0));
            out.put("canListKeys", PlatformPayload.booleanValue(false));
            out.put("supportedAccessibilities", PlatformPayload.list(new ArrayList<>()));
            out.put("supportedVerifications", PlatformPayload.list(new ArrayList<>()));
            out.put("biometricBinding", PlatformPayload.int64(BINDING_NONE));
            result.complete(PlatformPayload.object(out));
        }
    }

    private void handleQueryBiometricCapabilities(HuxerUIPlatformChannel.Result result) {
        int availability = queryStrongBiometricAvailability();
        Map<String, PlatformPayload> out = new HashMap<>();
        out.put("availability", PlatformPayload.int64(availability));
        List<PlatformPayload> kinds = new ArrayList<>();
        if (availability == BIO_AVAIL_AVAILABLE) {
            kinds.add(PlatformPayload.int64(BIO_KIND_UNKNOWN));
        }
        out.put("kinds", PlatformPayload.list(kinds));
        out.put("supportsBiometryOnly", PlatformPayload.booleanValue(true));
        out.put("supportsDeviceCredentialFallback", PlatformPayload.booleanValue(true));
        out.put("supportsEnrollmentInvalidation",
                PlatformPayload.booleanValue(Build.VERSION.SDK_INT >= Build.VERSION_CODES.N));
        out.put("keyBinding", PlatformPayload.int64(
                availability == BIO_AVAIL_AVAILABLE ? BINDING_HARDWARE : BINDING_NONE));
        result.complete(PlatformPayload.object(out));
    }

    private int queryStrongBiometricAvailability() {
        BiometricManager bm = BiometricManager.from(appContext);
        int status = bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG);
        switch (status) {
            case BiometricManager.BIOMETRIC_SUCCESS:
                return BIO_AVAIL_AVAILABLE;
            case BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE:
            case BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE:
            case BiometricManager.BIOMETRIC_ERROR_UNSUPPORTED:
                return BIO_AVAIL_NO_HARDWARE;
            case BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED:
                return isDeviceSecure() ? BIO_AVAIL_NOT_ENROLLED : BIO_AVAIL_PASSCODE_NOT_SET;
            case BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED:
                return BIO_AVAIL_DISABLED;
            default:
                return BIO_AVAIL_NO_HARDWARE;
        }
    }

    private boolean isDeviceSecure() {
        KeyguardManager km = (KeyguardManager) appContext.getSystemService(Context.KEYGUARD_SERVICE);
        return km != null && km.isDeviceSecure();
    }

    private Boolean probeHardwareBacked(KeyStore ks) {
        try {
            SecretKey key = getOrCreateAesKey(ks, ACC_AFTER_FIRST_UNLOCK);
            SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), ANDROID_KEYSTORE);
            KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                int level = info.getSecurityLevel();
                return level == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
                        || level == KeyProperties.SECURITY_LEVEL_STRONGBOX;
            }
            @SuppressWarnings("deprecation")
            boolean hw = info.isInsideSecureHardware();
            return hw;
        } catch (Exception ignored) {
            return null;
        }
    }

    // =========================================================================
    // Storage Operations
    // =========================================================================

    private void handleWrite(Map<String, PlatformPayload> fields, HuxerUIPlatformChannel.Result result) {
        String service = resolveService(fields.get("service").requireString());
        String scope = fields.get("scope").requireString();
        String key = fields.get("key").requireString();
        byte[] plaintext = fields.get("value").requireBytes();
        int accessibility = (int) fields.get("accessibility").requireInt64();
        int verification = (int) fields.get("verification").requireInt64();
        boolean overwrite = fields.get("overwrite").requireBoolean();

        try {
            if (accessibility == ACC_WHEN_PASSCODE_SET && !isDeviceSecure()) {
                result.fail("ss/biometric_not_enrolled",
                        "A secure device lock screen must be set for WhenPasscodeSetThisDeviceOnly",
                        PlatformPayload.nullValue());
                return;
            }
            if (verification == VER_BIOMETRY_CURRENT_SET && Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
                result.fail("ss/unsupported", "BiometryCurrentSet requires Android API 24+",
                        PlatformPayload.nullValue());
                return;
            }
            if (verification != VER_NONE) {
                int bio = queryStrongBiometricAvailability();
                if (verification == VER_BIOMETRY_OR_DEVICE) {
                    if (bio != BIO_AVAIL_AVAILABLE && !isDeviceSecure()) {
                        result.fail("ss/biometric_not_enrolled",
                                "Neither strong biometrics nor device lock screen credential is configured",
                                PlatformPayload.nullValue());
                        return;
                    }
                } else if (bio != BIO_AVAIL_AVAILABLE) {
                    result.fail(mapBioAvailabilityToError(bio),
                            "Strong biometric authentication is not available or enrolled",
                            PlatformPayload.nullValue());
                    return;
                }
            }

            File entryFile = entryFile(service, scope, key);
            if (!overwrite && entryFile.exists()) {
                result.fail("ss/already_exists", "An entry already exists for this key", PlatformPayload.nullValue());
                return;
            }

            KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
            ks.load(null);

            byte[] aad = buildAad(service, scope, key, accessibility, verification);
            byte[] iv;
            byte[] ciphertext;
            byte[] wrappedDek = new byte[0];

            if (verification == VER_NONE) {
                SecretKey aesKey = getOrCreateAesKey(ks, accessibility);
                Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
                cipher.init(Cipher.ENCRYPT_MODE, aesKey);
                cipher.updateAAD(aad);
                iv = cipher.getIV();
                ciphertext = cipher.doFinal(plaintext);
            } else {
                // Hybrid encryption: encrypt payload with a fresh random AES-256-GCM DEK and wrap the DEK
                // with the AndroidKeyStore RSA public key so writing requires no biometric prompt while reading
                // requires hardware-enforced BiometricPrompt.CryptoObject unlocking of the RSA private key.
                PublicKey pubKey = getOrCreateBiometricPublicKey(ks, accessibility, verification);
                byte[] dek = new byte[32];
                RANDOM.nextBytes(dek);
                try {
                    SecretKeySpec dekSpec = new SecretKeySpec(dek, "AES");
                    Cipher aesCipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
                    iv = new byte[GCM_IV_BYTES];
                    RANDOM.nextBytes(iv);
                    aesCipher.init(Cipher.ENCRYPT_MODE, dekSpec, new GCMParameterSpec(GCM_TAG_BITS, iv));
                    aesCipher.updateAAD(aad);
                    ciphertext = aesCipher.doFinal(plaintext);

                    Cipher rsaCipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION);
                    rsaCipher.init(Cipher.ENCRYPT_MODE, pubKey, RSA_OAEP_SPEC);
                    wrappedDek = rsaCipher.doFinal(dek);
                } finally {
                    Arrays.fill(dek, (byte) 0);
                }
            }

            writeEntryFileAtomic(entryFile, key, accessibility, verification, iv, wrappedDek, ciphertext);
            result.complete(PlatformPayload.nullValue());
        } catch (UserNotAuthenticatedException error) {
            result.fail("ss/storage_locked", "Device must be unlocked to write this credential",
                    PlatformPayload.nullValue());
        } catch (KeyPermanentlyInvalidatedException error) {
            result.fail("ss/key_invalidated", "Keystore key was permanently invalidated", PlatformPayload.nullValue());
        } catch (Exception error) {
            result.fail("ss/platform_failure", safeMessage(error, "Android Keystore write failed"),
                    PlatformPayload.nullValue());
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    private HuxerUIPlatformChannel.Cancellation handleRead(Map<String, PlatformPayload> fields,
            HuxerUIPlatformChannel.Result result) {
        String service = resolveService(fields.get("service").requireString());
        String scope = fields.get("scope").requireString();
        String key = fields.get("key").requireString();
        boolean hasPrompt = fields.get("hasPrompt").requireBoolean();

        AtomicBoolean canceled = new AtomicBoolean(false);
        final BiometricPrompt[] activePrompt = new BiometricPrompt[1];

        WORKER.execute(() -> {
            if (canceled.get()) return;
            try {
                File entryFile = entryFile(service, scope, key);
                if (!entryFile.exists()) {
                    result.complete(PlatformPayload.nullValue());
                    return;
                }
                StoredEntry entry = readEntryFile(entryFile);
                if (entry.accessibility == ACC_WHEN_PASSCODE_SET && !isDeviceSecure()) {
                    result.fail("ss/key_invalidated",
                            "Device lock screen was removed; credential protected with WhenPasscodeSetThisDeviceOnly is invalidated",
                            PlatformPayload.nullValue());
                    return;
                }

                byte[] aad = buildAad(service, scope, key, entry.accessibility, entry.verification);
                KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
                ks.load(null);

                if (entry.verification == VER_NONE) {
                    SecretKey aesKey = getExistingAesKey(ks, entry.accessibility);
                    if (aesKey == null) {
                        result.fail("ss/key_invalidated", "Keystore encryption key is no longer present",
                                PlatformPayload.nullValue());
                        return;
                    }
                    Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
                    cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, entry.iv));
                    cipher.updateAAD(aad);
                    byte[] plain = cipher.doFinal(entry.ciphertext);
                    result.complete(PlatformPayload.bytes(plain));
                    return;
                }

                // Verification-protected entry: require prompt + FragmentActivity + hardware CryptoObject.
                if (!hasPrompt) {
                    result.fail("ss/invalid_argument",
                            "ReadOptions::prompt is required to read a biometric-protected credential",
                            PlatformPayload.nullValue());
                    return;
                }
                if (!(activity instanceof FragmentActivity)) {
                    result.fail("ss/not_configured",
                            "Android BiometricPrompt requires a live FragmentActivity WindowHandle",
                            PlatformPayload.nullValue());
                    return;
                }

                PrivateKey privKey = getExistingBiometricPrivateKey(ks, entry.accessibility, entry.verification);
                if (privKey == null) {
                    result.fail("ss/key_invalidated", "Keystore biometric key is no longer present",
                            PlatformPayload.nullValue());
                    return;
                }
                Cipher rsaCipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION);
                try {
                    rsaCipher.init(Cipher.DECRYPT_MODE, privKey, RSA_OAEP_SPEC);
                } catch (KeyPermanentlyInvalidatedException error) {
                    result.fail("ss/key_invalidated",
                            "Biometric enrollment changed; credential key has been permanently invalidated",
                            PlatformPayload.nullValue());
                    return;
                }

                BiometricPrompt.PromptInfo promptInfo = buildPromptInfo(fields,
                        entry.verification == VER_BIOMETRY_OR_DEVICE ? AUTH_MODE_BIOMETRY_OR_DEVICE
                                : AUTH_MODE_BIOMETRY_ONLY);
                FragmentActivity fragmentActivity = (FragmentActivity) activity;

                MAIN.post(() -> {
                    if (canceled.get()) return;
                    BiometricPrompt prompt = new BiometricPrompt(fragmentActivity,
                            ContextCompat.getMainExecutor(fragmentActivity),
                            new BiometricPrompt.AuthenticationCallback() {
                                @Override
                                public void onAuthenticationSucceeded(
                                        @NonNull BiometricPrompt.AuthenticationResult authResult) {
                                    WORKER.execute(() -> {
                                        byte[] dek = null;
                                        try {
                                            BiometricPrompt.CryptoObject co = authResult.getCryptoObject();
                                            if (co == null || co.getCipher() == null) {
                                                result.fail("ss/platform_failure",
                                                        "BiometricPrompt did not return an unlocked CryptoObject",
                                                        PlatformPayload.nullValue());
                                                return;
                                            }
                                            dek = co.getCipher().doFinal(entry.wrappedDek);
                                            SecretKeySpec dekSpec = new SecretKeySpec(dek, "AES");
                                            Cipher aesCipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
                                            aesCipher.init(Cipher.DECRYPT_MODE, dekSpec,
                                                    new GCMParameterSpec(GCM_TAG_BITS, entry.iv));
                                            aesCipher.updateAAD(aad);
                                            byte[] plain = aesCipher.doFinal(entry.ciphertext);
                                            result.complete(PlatformPayload.bytes(plain));
                                        } catch (AEADBadTagException error) {
                                            result.fail("ss/data_corrupted",
                                                    "Credential AEAD authentication tag verification failed",
                                                    PlatformPayload.nullValue());
                                        } catch (Exception error) {
                                            result.fail("ss/platform_failure",
                                                    safeMessage(error, "Could not decrypt biometric credential"),
                                                    PlatformPayload.nullValue());
                                        } finally {
                                            if (dek != null) Arrays.fill(dek, (byte) 0);
                                        }
                                    });
                                }

                                @Override
                                public void onAuthenticationError(int errorCode, @NonNull CharSequence errString) {
                                    result.fail(mapBiometricPromptError(errorCode), errString.toString(),
                                            PlatformPayload.nullValue());
                                }
                            });
                    activePrompt[0] = prompt;
                    prompt.authenticate(promptInfo, new BiometricPrompt.CryptoObject(rsaCipher));
                });
            } catch (AEADBadTagException error) {
                result.fail("ss/data_corrupted", "Credential AEAD authentication tag verification failed",
                        PlatformPayload.nullValue());
            } catch (UserNotAuthenticatedException error) {
                result.fail("ss/storage_locked", "Device is locked and cannot decrypt this credential",
                        PlatformPayload.nullValue());
            } catch (KeyPermanentlyInvalidatedException error) {
                result.fail("ss/key_invalidated", "Keystore key was permanently invalidated",
                        PlatformPayload.nullValue());
            } catch (IOException error) {
                result.fail("ss/data_corrupted", safeMessage(error, "Stored credential record is corrupted"),
                        PlatformPayload.nullValue());
            } catch (Exception error) {
                result.fail("ss/platform_failure", safeMessage(error, "Android Keystore read failed"),
                        PlatformPayload.nullValue());
            }
        });

        return () -> {
            canceled.set(true);
            MAIN.post(() -> {
                if (activePrompt[0] != null) {
                    activePrompt[0].cancelAuthentication();
                }
            });
        };
    }

    private void handleContains(Map<String, PlatformPayload> fields, HuxerUIPlatformChannel.Result result) {
        String service = resolveService(fields.get("service").requireString());
        String scope = fields.get("scope").requireString();
        String key = fields.get("key").requireString();
        result.complete(PlatformPayload.booleanValue(entryFile(service, scope, key).exists()));
    }

    private void handleDelete(Map<String, PlatformPayload> fields, HuxerUIPlatformChannel.Result result) {
        String service = resolveService(fields.get("service").requireString());
        String scope = fields.get("scope").requireString();
        String key = fields.get("key").requireString();
        File file = entryFile(service, scope, key);
        boolean deleted = file.exists() && file.delete();
        result.complete(PlatformPayload.booleanValue(deleted));
    }

    private void handleListKeys(Map<String, PlatformPayload> fields, HuxerUIPlatformChannel.Result result) {
        String service = resolveService(fields.get("service").requireString());
        String scope = fields.get("scope").requireString();
        File dir = scopeDir(service, scope);
        List<PlatformPayload> keys = new ArrayList<>();
        File[] files = dir.listFiles();
        if (files != null) {
            for (File file : files) {
                if (!file.isFile() || !file.getName().endsWith(".ss")) continue;
                try {
                    StoredEntry entry = readEntryFile(file);
                    keys.add(PlatformPayload.string(entry.key));
                } catch (IOException ignored) {
                    // Skip unreadable/temporary files.
                }
            }
        }
        result.complete(PlatformPayload.list(keys));
    }

    private void handleClear(Map<String, PlatformPayload> fields, HuxerUIPlatformChannel.Result result) {
        String service = resolveService(fields.get("service").requireString());
        String scope = fields.get("scope").requireString();
        File dir = scopeDir(service, scope);
        File[] files = dir.listFiles();
        if (files != null) {
            for (File file : files) {
                //noinspection ResultOfMethodCallIgnored
                file.delete();
            }
        }
        result.complete(PlatformPayload.nullValue());
    }

    // =========================================================================
    // Standalone BiometricPrompt Authentication
    // =========================================================================

    private HuxerUIPlatformChannel.Cancellation handleAuthenticate(Map<String, PlatformPayload> fields,
            HuxerUIPlatformChannel.Result result) {
        if (!(activity instanceof FragmentActivity)) {
            result.fail("ss/not_configured",
                    "Android BiometricPrompt requires the HuxerUI host Activity to inherit from FragmentActivity",
                    PlatformPayload.nullValue());
            return null;
        }
        int mode = (int) fields.get("mode").requireInt64();
        int bio = queryStrongBiometricAvailability();
        if (mode == AUTH_MODE_BIOMETRY_ONLY && bio != BIO_AVAIL_AVAILABLE) {
            result.fail(mapBioAvailabilityToError(bio), "Strong biometric authentication is not available",
                    PlatformPayload.nullValue());
            return null;
        }
        if (mode == AUTH_MODE_BIOMETRY_OR_DEVICE && bio != BIO_AVAIL_AVAILABLE && !isDeviceSecure()) {
            result.fail("ss/biometric_not_enrolled",
                    "Neither biometrics nor device lock screen credential is configured",
                    PlatformPayload.nullValue());
            return null;
        }

        BiometricPrompt.PromptInfo promptInfo = buildPromptInfo(fields, mode);
        FragmentActivity fragmentActivity = (FragmentActivity) activity;
        AtomicBoolean canceled = new AtomicBoolean(false);
        final BiometricPrompt[] activePrompt = new BiometricPrompt[1];

        MAIN.post(() -> {
            if (canceled.get()) return;
            BiometricPrompt prompt = new BiometricPrompt(fragmentActivity,
                    ContextCompat.getMainExecutor(fragmentActivity),
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override
                        public void onAuthenticationSucceeded(
                                @NonNull BiometricPrompt.AuthenticationResult authResult) {
                            int type = authResult.getAuthenticationType();
                            int method = AUTH_METHOD_UNKNOWN;
                            if (type == BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC) {
                                method = AUTH_METHOD_BIOMETRY;
                            } else if (type == BiometricPrompt.AUTHENTICATION_RESULT_TYPE_DEVICE_CREDENTIAL) {
                                method = AUTH_METHOD_DEVICE;
                            }
                            result.complete(PlatformPayload.int64(method));
                        }

                        @Override
                        public void onAuthenticationError(int errorCode, @NonNull CharSequence errString) {
                            result.fail(mapBiometricPromptError(errorCode), errString.toString(),
                                    PlatformPayload.nullValue());
                        }
                    });
            activePrompt[0] = prompt;
            prompt.authenticate(promptInfo);
        });

        return () -> {
            canceled.set(true);
            MAIN.post(() -> {
                if (activePrompt[0] != null) {
                    activePrompt[0].cancelAuthentication();
                }
            });
        };
    }

    private static BiometricPrompt.PromptInfo buildPromptInfo(Map<String, PlatformPayload> fields, int mode) {
        String title = fields.get("title").requireString();
        String subtitle = fields.get("subtitle").requireString();
        String reason = fields.get("reason").requireString();
        String cancelLabel = fields.get("cancelLabel").requireString();
        boolean requireConfirmation = fields.get("requireConfirmation").requireBoolean();

        BiometricPrompt.PromptInfo.Builder builder = new BiometricPrompt.PromptInfo.Builder()
                .setTitle(title.isEmpty() ? reason : title)
                .setDescription(reason)
                .setConfirmationRequired(requireConfirmation);
        if (!subtitle.isEmpty()) {
            builder.setSubtitle(subtitle);
        }

        if (mode == AUTH_MODE_BIOMETRY_OR_DEVICE) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG
                        | BiometricManager.Authenticators.DEVICE_CREDENTIAL);
            } else {
                @SuppressWarnings("deprecation")
                BiometricPrompt.PromptInfo.Builder ignored = builder.setDeviceCredentialAllowed(true);
            }
        } else {
            builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG);
            builder.setNegativeButtonText(cancelLabel.isEmpty() ? "Cancel" : cancelLabel);
        }
        return builder.build();
    }

    // =========================================================================
    // Android Keystore Key Management
    // =========================================================================

    private static String aesAlias(int accessibility) {
        return "huxerui.ss.v1.aes.acc" + accessibility;
    }

    private static String rsaAlias(int accessibility, int verification) {
        return "huxerui.ss.v1.rsa.acc" + accessibility + ".ver" + verification;
    }

    private static SecretKey getExistingAesKey(KeyStore ks, int accessibility) throws GeneralSecurityException {
        String alias = aesAlias(accessibility);
        if (!ks.containsAlias(alias)) return null;
        return (SecretKey) ks.getKey(alias, null);
    }

    private static SecretKey getOrCreateAesKey(KeyStore ks, int accessibility) throws GeneralSecurityException {
        SecretKey existing = getExistingAesKey(ks, accessibility);
        if (existing != null) return existing;

        String alias = aesAlias(accessibility);
        KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(
                alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && accessibility != ACC_AFTER_FIRST_UNLOCK) {
            spec.setUnlockedDeviceRequired(true);
        }
        KeyGenerator keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
        keyGen.init(spec.build());
        return keyGen.generateKey();
    }

    private static PrivateKey getExistingBiometricPrivateKey(KeyStore ks, int accessibility, int verification)
            throws GeneralSecurityException {
        String alias = rsaAlias(accessibility, verification);
        if (!ks.containsAlias(alias)) return null;
        return (PrivateKey) ks.getKey(alias, null);
    }

    private static PublicKey getOrCreateBiometricPublicKey(KeyStore ks, int accessibility, int verification)
            throws GeneralSecurityException {
        String alias = rsaAlias(accessibility, verification);
        if (ks.containsAlias(alias)) {
            return ks.getCertificate(alias).getPublicKey();
        }

        KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(
                alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(2048)
                .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                .setUserAuthenticationRequired(true);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && accessibility != ACC_AFTER_FIRST_UNLOCK) {
            spec.setUnlockedDeviceRequired(true);
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            spec.setInvalidatedByBiometricEnrollment(verification == VER_BIOMETRY_CURRENT_SET);
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            int authTypes = KeyProperties.AUTH_BIOMETRIC_STRONG;
            if (verification == VER_BIOMETRY_OR_DEVICE) {
                authTypes |= KeyProperties.AUTH_DEVICE_CREDENTIAL;
            }
            spec.setUserAuthenticationParameters(0, authTypes);
        } else {
            @SuppressWarnings("deprecation")
            KeyGenParameterSpec.Builder ignored = spec.setUserAuthenticationValidityDurationSeconds(-1);
        }

        KeyPairGenerator kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, ANDROID_KEYSTORE);
        kpg.initialize(spec.build());
        return kpg.generateKeyPair().getPublic();
    }

    // =========================================================================
    // Vault File Persistence (getNoBackupFilesDir)
    // =========================================================================

    private static final class StoredEntry {
        String key;
        int accessibility;
        int verification;
        byte[] iv;
        byte[] wrappedDek;
        byte[] ciphertext;
    }

    private String resolveService(String explicit) {
        return (explicit != null && !explicit.isEmpty()) ? explicit : appContext.getPackageName();
    }

    private File scopeDir(String service, String scope) {
        File root = new File(appContext.getNoBackupFilesDir(), "huxerui_securestorage");
        File dir = new File(new File(root, sha256Hex(service)), sha256Hex(scope));
        if (!dir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
        }
        return dir;
    }

    private File entryFile(String service, String scope, String key) {
        return new File(scopeDir(service, scope), sha256Hex(key) + ".ss");
    }

    private static void writeEntryFileAtomic(File target, String key, int accessibility, int verification,
            byte[] iv, byte[] wrappedDek, byte[] ciphertext) throws IOException {
        File parent = target.getParentFile();
        if (parent != null && !parent.exists()) {
            //noinspection ResultOfMethodCallIgnored
            parent.mkdirs();
        }
        File temp = new File(parent, target.getName() + ".tmp");
        try (DataOutputStream out = new DataOutputStream(new FileOutputStream(temp))) {
            out.writeInt(ENTRY_FORMAT_VERSION);
            byte[] keyBytes = key.getBytes(StandardCharsets.UTF_8);
            out.writeInt(keyBytes.length);
            out.write(keyBytes);
            out.writeByte(accessibility);
            out.writeByte(verification);
            out.writeInt(iv.length);
            out.write(iv);
            out.writeInt(wrappedDek.length);
            out.write(wrappedDek);
            out.writeInt(ciphertext.length);
            out.write(ciphertext);
            out.flush();
        }
        if (target.exists() && !target.delete()) {
            throw new IOException("Could not replace existing credential file");
        }
        if (!temp.renameTo(target)) {
            //noinspection ResultOfMethodCallIgnored
            temp.delete();
            throw new IOException("Could not atomically commit credential file");
        }
    }

    private static StoredEntry readEntryFile(File file) throws IOException {
        try (DataInputStream in = new DataInputStream(new FileInputStream(file))) {
            int version = in.readInt();
            if (version != ENTRY_FORMAT_VERSION) {
                throw new IOException("Unsupported credential entry version");
            }
            int keyLen = in.readInt();
            if (keyLen <= 0 || keyLen > 256) throw new IOException("Invalid key length");
            byte[] keyBytes = new byte[keyLen];
            in.readFully(keyBytes);

            StoredEntry entry = new StoredEntry();
            entry.key = new String(keyBytes, StandardCharsets.UTF_8);
            entry.accessibility = in.readUnsignedByte();
            entry.verification = in.readUnsignedByte();

            int ivLen = in.readInt();
            if (ivLen <= 0 || ivLen > 64) throw new IOException("Invalid IV length");
            entry.iv = new byte[ivLen];
            in.readFully(entry.iv);

            int dekLen = in.readInt();
            if (dekLen < 0 || dekLen > 4096) throw new IOException("Invalid wrapped DEK length");
            entry.wrappedDek = new byte[dekLen];
            if (dekLen > 0) in.readFully(entry.wrappedDek);

            int ctLen = in.readInt();
            if (ctLen < 0 || ctLen > MAX_VALUE_BYTES + 1024) throw new IOException("Invalid ciphertext length");
            entry.ciphertext = new byte[ctLen];
            if (ctLen > 0) in.readFully(entry.ciphertext);
            return entry;
        }
    }

    private static byte[] buildAad(String service, String scope, String key, int accessibility, int verification) {
        String s = "huxerui.ss.android.v1|" + service + "|" + scope + "|" + key + "|"
                + accessibility + "|" + verification;
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String mapBioAvailabilityToError(int avail) {
        switch (avail) {
            case BIO_AVAIL_NOT_ENROLLED:
            case BIO_AVAIL_PASSCODE_NOT_SET:
                return "ss/biometric_not_enrolled";
            case BIO_AVAIL_DISABLED:
                return "ss/permission_denied";
            default:
                return "ss/biometric_unavailable";
        }
    }

    private static String mapBiometricPromptError(int errorCode) {
        switch (errorCode) {
            case BiometricPrompt.ERROR_USER_CANCELED:
            case BiometricPrompt.ERROR_NEGATIVE_BUTTON:
            case BiometricPrompt.ERROR_CANCELED:
                return "ss/user_canceled";
            case BiometricPrompt.ERROR_LOCKOUT:
            case BiometricPrompt.ERROR_LOCKOUT_PERMANENT:
                return "ss/biometric_lockout";
            case BiometricPrompt.ERROR_NO_BIOMETRICS:
            case BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL:
                return "ss/biometric_not_enrolled";
            case BiometricPrompt.ERROR_HW_NOT_PRESENT:
            case BiometricPrompt.ERROR_HW_UNAVAILABLE:
                return "ss/biometric_unavailable";
            default:
                return "ss/auth_failed";
        }
    }

    private static String safeMessage(Throwable error, String fallback) {
        String msg = error.getMessage();
        return (msg != null && !msg.isEmpty()) ? (fallback + ": " + msg) : fallback;
    }
}
