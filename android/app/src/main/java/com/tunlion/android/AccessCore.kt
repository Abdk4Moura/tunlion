package com.tunlion.android

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.tunlion_core.CoreException
import uniffi.tunlion_core.CoreSessionInterface

/**
 * Rules and groups over the core's FFI. Each call answers the CLI's JSON (desktop/common/access-contract),
 * read by [AccessJson] as the fixtures are, so the app and the CLI share one contract. A change names devices
 * by key and groups by id ([AccessRequest]); a queued change is confirmed or discarded by its name. Every call
 * runs on the IO dispatcher: a change blocks on the chip key's fingerprint prompt. A core error comes back in
 * the error shape with the core's words, so the screens show it and nothing is shown as done.
 */
internal class AccessCore(private val session: () -> CoreSessionInterface) {
    suspend fun rules(): String = call { it.accessRules() }

    suspend fun groups(): String = call { it.accessGroups() }

    suspend fun preview(change: AccessChange): String = call { s -> s.accessPreview(AccessRequest.of(change, s.accessGroups())) }

    suspend fun apply(change: AccessChange): String = call { s ->
        when (change) {
            is AccessChange.Confirm -> s.accessPendingConfirm(change.rule)
            is AccessChange.Discard -> s.accessPendingDiscard(change.rule)
            else -> s.accessApply(AccessRequest.of(change, s.accessGroups()))
        }
    }

    private suspend fun call(f: (CoreSessionInterface) -> String): String = withContext(Dispatchers.IO) {
        try {
            f(session())
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (e: CoreException) {
            errorShape(e)
        } catch (e: AccessJson.Failure) {
            AccessJson.error("usage", 2, e.message ?: "That change can't be made as it stands.")
        }
    }

    companion object {
        /** A core error in the contract's error shape: the CLI's code and exit for the same refusal. */
        fun errorShape(e: CoreException): String = when (e) {
            is CoreException.Usage -> AccessJson.error("usage", 2, e.v1)
            is CoreException.Refused -> AccessJson.error("denied", 4, e.v1)
            is CoreException.Identity -> AccessJson.error("identity", 3, e.v1)
            is CoreException.Cancelled -> AccessJson.error("cancelled", 130, "Cancelled at the fingerprint prompt. Nothing was signed.")
            is CoreException.Io -> AccessJson.error("io", 1, e.v1)
            is CoreException.Engine -> AccessJson.error("error", 1, e.v1)
            else -> AccessJson.error("error", 1, "The core reported ${e.javaClass.simpleName}. Nothing was changed.")
        }
    }
}
