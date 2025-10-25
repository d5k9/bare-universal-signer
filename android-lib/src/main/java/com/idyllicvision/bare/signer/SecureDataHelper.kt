package com.idyllicvision.bare.signer

import android.os.Handler
import android.os.Looper
import android.util.Log
import androidx.fragment.app.FragmentActivity
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class SecureDataHelper private constructor() {

    private var activity: FragmentActivity? = null
    private var secureStorage: SecureStorage? = null
    private var biometricHelper: BiometricHelper? = null

    fun saveEncryptedTextSync(
            text: String,
            timeoutSeconds: Long = 60
    ) {
        Log.d(
                "SecureDataHelper",
                "saveEncryptedTextSync called with text length: ${text.length}"
        )

        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw IllegalStateException("saveEncryptedTextSync() must not be called on the main thread")
        }

        if (activity == null || secureStorage == null || biometricHelper == null) {
            throw IllegalStateException("Security components not initialized")
        }
        if (text.isEmpty()) {
            throw IllegalArgumentException("Text cannot be empty")
        }
        if (!biometricHelper!!.canAuthenticate()) {
            throw IllegalStateException("Please set up a screen lock (PIN/password/biometric) in device settings first")
        }

        val latch = CountDownLatch(1)
        var error: Exception? = null

        Handler(Looper.getMainLooper()).post {
            try {
                val cipher = secureStorage!!.getEncryptCipher()
                biometricHelper!!.showBiometricPrompt(
                        cipher = cipher,
                        title = "Authenticate to Save",
                        subtitle = "Confirm your identity to encrypt and save the text",
                        onSuccess = { authenticatedCipher ->
                            try {
                                secureStorage!!.saveEncryptedText(authenticatedCipher, text)
                                Log.d("SecureDataHelper", "Text saved successfully")
                            } catch (e: Exception) {
                                error = Exception("Failed to save: ${e.message}", e)
                                Log.e("SecureDataHelper", "Save failed", e)
                            } finally {
                                latch.countDown()
                            }
                        },
                        onError = { err ->
                            error = Exception("Authentication failed: $err")
                            Log.e("SecureDataHelper", "Auth error: $err")
                            latch.countDown()
                        }
                )
            } catch (e: Exception) {
                error = Exception("Failed to initialize encryption: ${e.message}", e)
                Log.e("SecureDataHelper", "Encryption init failed", e)
                latch.countDown()
            }
        }

        if (!latch.await(timeoutSeconds, TimeUnit.SECONDS)) {
            throw Exception("Authentication timeout after $timeoutSeconds seconds")
        }

        error?.let { throw it }
    }

    @Throws(Exception::class)
    fun getDecryptedTextSync(timeoutSeconds: Long = 60): String {

        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw IllegalStateException("getDecryptedTextSync() must not be called on the main thread")
        }

        if (activity == null || secureStorage == null || biometricHelper == null) {
            throw IllegalStateException("Security components not initialized")
        }

        if (!biometricHelper!!.canAuthenticate()) {
            throw IllegalStateException("Please set up a screen lock (PIN/password/biometric) in device settings first")
        }

        if (!secureStorage!!.hasStoredData()) {
            throw IllegalStateException("No encrypted data found. Please save text first.")
        }

        val latch = CountDownLatch(1)
        var result: String? = null
        var error: Exception? = null

        Handler(Looper.getMainLooper()).post {
            try {
                val cipher = secureStorage!!.getDecryptCipher()
                biometricHelper!!.showBiometricPrompt(
                    cipher = cipher,
                    title = "Authenticate to Load",
                    subtitle = "Confirm your identity to decrypt and load the text",
                    onSuccess = { authenticatedCipher ->
                        try {
                            result = secureStorage!!.decryptText(authenticatedCipher)
                            Log.d("SecureDataHelper", "Text decrypted successfully")
                        } catch (e: Exception) {
                            error = Exception("Failed to decrypt: ${e.message}", e)
                            Log.e("SecureDataHelper", "Decrypt failed", e)
                        } finally {
                            latch.countDown()
                        }
                    },
                    onError = { errorMsg ->
                        error = Exception("Authentication failed: $errorMsg")
                        Log.e("SecureDataHelper", "Auth error: $errorMsg")
                        latch.countDown()
                    }
                )
            } catch (e: Exception) {
                error = Exception("Failed to initialize decryption: ${e.message}", e)
                Log.e("SecureDataHelper", "Decryption init failed", e)
                latch.countDown()
            }
        }

        if (!latch.await(timeoutSeconds, TimeUnit.SECONDS)) {
            throw Exception("Authentication timeout after $timeoutSeconds seconds")
        }

        error?.let { throw it }
        return result ?: throw Exception("Unknown error: result is null")
    }

    fun getDecryptedTextAsync(callback: (String) -> Unit) {
        if (activity == null || secureStorage == null || biometricHelper == null) {
            callback("Security components not initialized")
            return
        }

        if (!biometricHelper!!.canAuthenticate()) {
            callback("Please set up a screen lock (PIN/password/biometric) in device settings first")
            return
        }

        if (!secureStorage!!.hasStoredData()) {
            callback("No encrypted data found. Please save text first.")
            return
        }

        try {
            val cipher = secureStorage!!.getDecryptCipher()
            biometricHelper!!.showBiometricPrompt(
                cipher = cipher,
                title = "Authenticate to Load",
                subtitle = "Confirm your identity to decrypt and load the text",
                onSuccess = { authenticatedCipher ->
                    try {
                        val decryptedText = secureStorage!!.decryptText(authenticatedCipher)
                        callback(decryptedText)
                    } catch (e: Exception) {
                        callback("Failed to decrypt: ${e.message}")
                        Log.e("SecureDataHelper", "Decrypt failed", e)
                    }
                },
                onError = { error ->
                    callback("Authentication failed: $error")
                    Log.e("SecureDataHelper", "Auth error: $error")
                }
            )
        } catch (e: Exception) {
            callback("Failed to load: ${e.message}")
            Log.e("SecureDataHelper", "Load failed", e)
        }
    }

    companion object {
        @Volatile
        private var instance: SecureDataHelper? = null

        @JvmStatic
        fun getInstance(): SecureDataHelper {
            return instance ?: synchronized(this) {
                instance ?: SecureDataHelper().also { instance = it }
            }
        }

        @JvmStatic
        fun initialize(
            activity: FragmentActivity,
            secureStorage: SecureStorage,
            biometricHelper: BiometricHelper
        ) {
            getInstance().apply {
                this.activity = activity
                this.secureStorage = secureStorage
                this.biometricHelper = biometricHelper
            }
        }

        @JvmStatic
        fun saveEncryptedTextNative(text: String, timeoutSeconds: Long = 60) {
            getInstance().saveEncryptedTextSync(text, timeoutSeconds)
        }

        @JvmStatic
        @Throws(Exception::class)
        fun getDecryptedTextNative(timeoutSeconds: Long = 60): String {
            return getInstance().getDecryptedTextSync(timeoutSeconds)
        }
    }
}
