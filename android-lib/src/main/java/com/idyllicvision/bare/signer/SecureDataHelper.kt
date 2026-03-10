package com.idyllicvision.bare.signer

import android.os.Handler
import android.os.Looper
import android.util.Log
import androidx.fragment.app.FragmentActivity
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class SecureDataHelper private constructor() {

    private var activity: FragmentActivity? = null
    private val storageCache = ConcurrentHashMap<String, SecureStorage>()
    private var biometricHelper: BiometricHelper? = null

    private fun getStorage(name: String): SecureStorage {
        return storageCache.computeIfAbsent(name) {
            SecureStorage(activity!!.applicationContext, it)
        }
    }

    fun saveEncryptedTextSync(
        text: String,
        name: String,
        timeoutSeconds: Long = 60,
        requireBiometric: Boolean = true,
        allowDeviceCredential: Boolean = true,
        title: String? = null,
        subtitle: String? = null,
        description: String? = null,
        cancel: String? = null,
    ) {

        Log.d(
            "SecureDataHelper",
            "saveEncryptedTextSync called with text length: ${text.length}, name: $name"
        )

        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw IllegalStateException("saveEncryptedTextSync() must not be called on the main thread")
        }
        if (activity == null || biometricHelper == null) {
            throw IllegalStateException("Security components not initialized")
        }
        if (text.isEmpty()) {
            throw IllegalArgumentException("Text cannot be empty")
        }
        if (!biometricHelper!!.canAuthenticate()) {
            throw IllegalStateException("Please set up a screen lock (PIN/password/biometric) in device settings first")
        }

        val storage = getStorage(name)
        val latch = CountDownLatch(1)
        var error: Exception? = null

        Handler(Looper.getMainLooper()).post {
            try {
                val cipher = storage.getEncryptCipher()

                biometricHelper!!.showBiometricPrompt(
                    cipher = cipher,
                    title = title ?: "Authenticate to Save",
                    subtitle = subtitle ?: "Confirm your identity to encrypt and save the text",
                    description = description ?: "Description",
                    cancel = cancel ?: "Cancel",
                    requireBiometric = requireBiometric,
                    allowDeviceCredential = allowDeviceCredential,
                    onSuccess = { c ->
                        try {
                            storage.saveEncryptedText(c, text)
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
    fun getDecryptedTextSync(
        name: String,
        timeoutSeconds: Long = 60,
        requireBiometric: Boolean = true,
        allowDeviceCredential: Boolean = true,
        title: String? = null,
        subtitle: String? = null,
        description: String? = null,
        cancel: String? = null,
    ): String {

        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw IllegalStateException("getDecryptedTextSync() must not be called on the main thread")
        }
        if (activity == null || biometricHelper == null) {
            throw IllegalStateException("Security components not initialized")
        }
        if (!biometricHelper!!.canAuthenticate()) {
            throw IllegalStateException("Please set up a screen lock (PIN/password/biometric) in device settings first")
        }

        val storage = getStorage(name)
        if (!storage.hasStoredData()) {
            throw IllegalStateException("No encrypted data found. Please save text first.")
        }

        val latch = CountDownLatch(1)
        var result: String? = null
        var error: Exception? = null

        Handler(Looper.getMainLooper()).post {
            try {
                val cipher = storage.getDecryptCipher()
                biometricHelper!!.showBiometricPrompt(
                    cipher = cipher,
                    title = title ?: "Authenticate to Load",
                    subtitle = subtitle ?: "Confirm your identity to decrypt and load the text",
                    description = description ?: "",
                    cancel = cancel ?: "Cancel",
                    requireBiometric = requireBiometric,
                    allowDeviceCredential = allowDeviceCredential,
                    onSuccess = { authenticatedCipher ->
                        try {
                            result = storage.decryptText(authenticatedCipher)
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

    @Throws(Exception::class)
    fun deleteEncryptedTextSync(
        name: String,
        timeoutSeconds: Long = 60,
        requireBiometric: Boolean = true,
        allowDeviceCredential: Boolean = true,
        title: String? = null,
        subtitle: String? = null,
        description: String? = null,
        cancel: String? = null,
        preserveKey: Boolean = true,
    ) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            throw IllegalStateException("deleteEncryptedTextSync() must not be called on the main thread")
        }
        if (activity == null || biometricHelper == null) {
            throw IllegalStateException("Security components not initialized")
        }

        val storage = getStorage(name)
        if (!storage.hasStoredData()) {
            Log.d("SecureDataHelper", "No encrypted data to delete — treat as success")
            return
        }

        val wantsPrompt = (requireBiometric || allowDeviceCredential)
        val latch = CountDownLatch(1)
        var error: Exception? = null

        if (!wantsPrompt) {
            try {
                storage.clearEncryptedText(preserveKey)
            } catch (e: Exception) {
                error = e
            }
            if (error != null) throw error
            return
        }

        Handler(Looper.getMainLooper()).post {
            try {
                val cipher = storage.getEncryptCipher()
                biometricHelper!!.showBiometricPrompt(
                    cipher = cipher,
                    title = title ?: "Authenticate to Delete",
                    subtitle = subtitle ?: "Confirm your identity to delete the stored data",
                    description = description ?: "",
                    cancel = cancel ?: "Cancel",
                    requireBiometric = requireBiometric,
                    allowDeviceCredential = allowDeviceCredential,
                    onSuccess = {
                        try {
                            storage.clearEncryptedText(preserveKey)
                            Log.d("SecureDataHelper", "Encrypted data deleted successfully")
                        } catch (e: Exception) {
                            error = Exception("Failed to delete: ${e.message}", e)
                            Log.e("SecureDataHelper", "Delete failed", e)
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
                error = Exception("Failed to initialize auth: ${e.message}", e)
                Log.e("SecureDataHelper", "Delete init failed", e)
                latch.countDown()
            }
        }

        if (!latch.await(timeoutSeconds, TimeUnit.SECONDS)) {
            throw Exception("Authentication timeout after $timeoutSeconds seconds")
        }
        error?.let { throw it }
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
            biometricHelper: BiometricHelper
        ) {
            getInstance().apply {
                this.activity = activity
                this.biometricHelper = biometricHelper
            }
        }

        @JvmStatic
        fun saveEncryptedTextNative(
            text: String,
            name: String,
            timeoutSeconds: Long = 60,
            requireBiometric: Boolean,
            allowDeviceCredential: Boolean,
            title: String?,
            subtitle: String?,
            description: String?,
            cancel: String?
        ) {
            getInstance().saveEncryptedTextSync(
                text,
                name,
                timeoutSeconds,
                requireBiometric,
                allowDeviceCredential,
                title,
                subtitle,
                description,
                cancel
            )
        }

        @JvmStatic
        @Throws(Exception::class)
        fun getDecryptedTextNative(
            name: String,
            timeoutSeconds: Long = 60,
            requireBiometric: Boolean,
            allowDeviceCredential: Boolean,
            title: String?,
            subtitle: String?,
            description: String?,
            cancel: String?
        ): String {
            return getInstance().getDecryptedTextSync(
                name,
                timeoutSeconds,
                requireBiometric,
                allowDeviceCredential,
                title,
                subtitle,
                description,
                cancel
            )
        }

        @JvmStatic
        @Throws(Exception::class)
        fun deleteEncryptedTextNative(
            name: String,
            timeoutSeconds: Long = 60,
            requireBiometric: Boolean,
            allowDeviceCredential: Boolean,
            title: String?,
            subtitle: String?,
            description: String?,
            cancel: String?,
            preserveKey: Boolean = true
        ) {
            getInstance().deleteEncryptedTextSync(
                name,
                timeoutSeconds,
                requireBiometric,
                allowDeviceCredential,
                title,
                subtitle,
                description,
                cancel,
                preserveKey
            )
        }
    }
}
