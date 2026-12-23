package com.example.plugin

import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse

data class TestAuthProfile(
    val id: String,
    val displayName: String,
    val cookie: String = "",
    val authorization: String = "",
    val identityMarkers: Set<String> = emptySet(),
    val origin: String = "",
    val sessionFingerprint: String = ""
) {
    val isConfigured: Boolean
        get() = cookie.isNotBlank() || authorization.isNotBlank()

    override fun toString(): String =
        "TestAuthProfile(" +
                "id=$id, " +
                "displayName=$displayName, " +
                "cookieConfigured=${cookie.isNotBlank()}, " +
                "authorizationConfigured=${authorization.isNotBlank()}, " +
                "identityMarkerCount=${identityMarkers.size})"
}

data class ProfileResourceSnapshot(
    val profileId: String,
    val profileName: String,
    val url: String,
    val statusCode: Int,
    val response: HttpResponse,
    val contentType: String?,
    val ownershipFields: Map<String, String>,
    val resourceIdentifiers: Map<String, String>,
    val sensitiveFields: Map<String, String>,
    val request: HttpRequest
)

/**
 * Модель перехваченного HTTP-запроса и извлечённых параметров.
 */
data class TrackedRequest(
    val url: String,
    val method: String,
    val originalRequest: HttpRequest,
    val pathParams: List<String> = emptyList(),
    val queryParams: Map<String, String> = emptyMap(),
    val jsonBodyFields: Map<String, Any?> = emptyMap()
)

/**
 * Модель найденной уязвимости для Dashboard.
 */
data class VulnerabilityFinding(
    val url: String,
    val type: String,
    val severity: String,
    val details: String,
    val request: HttpRequest,
    val timestamp: Long = System.currentTimeMillis(),
    val successfulVectors: List<String> = emptyList(),
    val statusCode: Int = 0,
    val responseDiff: Double? = null,
    val victimIdReflected: Boolean = false,
    val sensitiveDataFound: Boolean = false,
    val response: HttpResponse? = null
)

/**
 * Запись аудита одной мутации.
 */
data class AuditStep(
    val url: String,
    val method: String,
    val vectorType: String,
    val mutatedRequestRaw: String,
    val responseStatusCode: Int,
    val responseBodySnippet: String,
    val verdictLabel: String,
    val responseDiffPercent: Double,
    val victimIdReflected: Boolean,
    val sensitiveDataFound: Boolean,
    val timestamp: Long = System.currentTimeMillis()
)