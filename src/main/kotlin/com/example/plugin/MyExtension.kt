package com.example.plugin

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.ToolType
import burp.api.montoya.http.handler.*
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.node.ObjectNode
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

enum class ResponseCheckResult {
    SAFE,
    ERROR_GENERIC,
    INFO_LEAK
}

sealed class IdorVerdict(
    val severity: String,
    val label: String
) {
    object CriticalModification :
        IdorVerdict("Critical", "CRITICAL: Data Modification")

    object HighExposure :
        IdorVerdict("High", "HIGH: Data Exposure")

    object MediumPotential :
        IdorVerdict("Medium", "MEDIUM: Potential Exposure")

    object SafeDenied :
        IdorVerdict("Info", "SAFE: Access Denied")

    object FalsePositive :
        IdorVerdict("Low", "LOW: False Positive / No Impact")
}

data class IdorAnalysisResult(
    val verdict: IdorVerdict,
    val statusCode: Int,
    val containsVictimId: Boolean,
    val containsSensitiveData: Boolean,
    val similarityPercentage: Double,
    val detailsMessage: String
) {
    companion object {
        const val IDENTICAL_SIMILARITY_THRESHOLD_PERCENT = 99.0
    }

    val isResponseIdentical: Boolean
        get() = similarityPercentage <=
                100.0 - IDENTICAL_SIMILARITY_THRESHOLD_PERCENT
}

class MyExtension : BurpExtension {

    @Volatile
    private var nucleiUnavailableLogged = false

    private var extensionApi: MontoyaApi? = null

    @Volatile
    private var nucleiPreflightGeneration = 0

    private lateinit var dashboard: AutoScannerDashboardPanel

    private val trackedRequests =
        CopyOnWriteArrayList<TrackedRequest>()

    private val trackedRequestKeys =
        ConcurrentHashMap.newKeySet<String>()

    private val loggedInfoLeaks =
        ConcurrentHashMap.newKeySet<String>()

    private val allVectorsByFinding =
        ConcurrentHashMap<String, List<String>>()

    private val auditLog =
        CopyOnWriteArrayList<AuditStep>()

    private val activeSessions =
        ConcurrentHashMap<String, CountDownLatch>()

    private val activeScanCount =
        AtomicInteger(0)

    private val idorExecutor =
        ThreadPoolExecutor(
            2,
            2,
            0L,
            TimeUnit.MILLISECONDS,
            ArrayBlockingQueue<Runnable>(40),
            java.util.concurrent.ThreadFactory { task: Runnable ->
                val worker = Thread(task, "idor-worker")
                worker.setDaemon(true)
                worker
            },
            ThreadPoolExecutor.AbortPolicy()
        )

    // Состояние автоматического сбора авторизованных сессий.
    private val profileCaptureLock = Any()

    private val profileCaptureLimitLogged =
        ConcurrentHashMap.newKeySet<String>()

    // Ограниченная очередь Nuclei: только один процесс одновременно.
    private val nucleiScanKeys =
        ConcurrentHashMap.newKeySet<String>()

    private val nucleiExecutor =
        ThreadPoolExecutor(
            1,
            1,
            0L,
            TimeUnit.MILLISECONDS,
            ArrayBlockingQueue<Runnable>(20),
            java.util.concurrent.ThreadFactory { task: Runnable ->
                val worker = Thread(task, "nuclei-worker")
                worker.setDaemon(true)
                worker
            },
            ThreadPoolExecutor.AbortPolicy()
        )

    private val strictInfoLeakPatterns = listOf(
        Regex(
            """(?is)\b[\w.$]*(?:Exception|Error)(?::[^\r\n]*)?(?:\r?\n\s+at\s+[\w.$]+\([^)\r\n]+:\d+\)){1,}"""
        ),

        Regex(
            """(?is)Traceback \(most recent call last\):(?:\r?\n\s+File "[^"]+", line \d+(?:, in [^\r\n]+)?)+"""
        ),

        Regex(
            """(?i)\bjava\.lang\.[A-Za-z_$][\w$]*(?:Exception|Error)\b"""
        ),

        Regex(
            """(?i)\b(?:PDOException|SQLException|SQLSyntaxErrorException)\b|\bSQLSTATE\[[0-9A-Z]{5}\]"""
        ),

        Regex(
            """(?im)\b(?:Fatal error|Parse error|Warning|Notice):[^\r\n]{1,300}\bin\s+\S+\s+on line\s+\d+\b"""
        ),

        Regex(
            """(?im)\b(?:Undefined index|Undefined variable)\b[^\r\n]{0,200}\bin\s+\S+\s+on line\s+\d+\b"""
        ),

        Regex(
            """(?im)\bFailed to open stream\b[^\r\n]{0,200}\bin\s+\S+\s+on line\s+\d+\b"""
        ),

        Regex(
            """(?i)(?:[A-Z]:\\(?:[^\\\r\n]+\\)*[^\\\r\n]+|/(?:var/www|usr/local|home)/[^\s"'<>]+)"""
        )
    )

    private val identifierFieldNames = setOf(
        "id", "userid", "uid", "ownerid",
        "customerid", "accountid", "profileid",
        "tenantid", "orgid", "companyid",
        "employeeid", "createdbyid",
        "orderid", "basketid", "uuid"
    )

    private val identifierFieldAliases = setOf(
        "account", "order", "basket", "profile",
        "customer", "tenant", "org", "company",
        "organization", "employee", "cart",
        "address", "card"
    )

    private val sensitiveOwnershipContexts = setOf(
        "user",
        "owner",
        "account",
        "profile",
        "customer",
        "member",
        "tenant",
        "organization",
        "employee"
    )

    private data class ScopedPathIdentifier(
        val segmentIndex: Int,
        val resourceSegment: String,
        val value: String
    )

    companion object {
        const val DIFF_THRESHOLD_PERCENT = 15.0

        val currentInstance: MyExtension?
            get() = INSTANCE

        @Volatile
        private var INSTANCE: MyExtension? = null
    }

    // ================================================================
    // ИНИЦИАЛИЗАЦИЯ
    // ================================================================

    override fun initialize(api: MontoyaApi) {
        INSTANCE = this
        extensionApi = api

        ScannerConfig.isNucleiAvailable = false

        api.extension().setName("Burp AutoScanner Pro")

        api.logging().logToOutput("========================================")
        api.logging().logToOutput("[+] Burp AutoScanner Pro загружен!")
        api.logging().logToOutput(
            "[+] Режим: Async + Safe JSON Mutation + Nuclei Orchestration + UI Dashboard"
        )
        api.logging().logToOutput("========================================")

        dashboard = AutoScannerDashboardPanel(api)

        api.userInterface().registerSuiteTab(
            "AutoScanner Dashboard",
            dashboard
        )

        startNucleiPreflight(api)

        thread(
            name = "scan-finalizer",
            start = true,
            isDaemon = true
        ) {
            awaitAllScansAndFinalize(api)
        }

        api.http().registerHttpHandler(object : HttpHandler {

            override fun handleHttpRequestToBeSent(
                requestToBeSent: HttpRequestToBeSent
            ): RequestToBeSentAction {

                if (
                    requestToBeSent.toolSource()
                        .isFromTool(ToolType.PROXY)
                ) {
                    val url = requestToBeSent.url()

                    if (isRealtimeTransportUrl(url)) {
                        return RequestToBeSentAction.continueWith(
                            requestToBeSent
                        )
                    }

                    val cookieHeader =
                        requestToBeSent.headerValue("Cookie")

                    val authorizationHeader =
                        requestToBeSent.headerValue("Authorization")

                    val method =
                        requestToBeSent.method().uppercase()

                    val resourcePath =
                        url.substringBefore("?").substringBefore("#")

                    if (
                        ScannerConfig.ignoredExtensions.any { extension ->
                            resourcePath.endsWith(
                                extension,
                                ignoreCase = true
                            )
                        }
                    ) {
                        return RequestToBeSentAction.continueWith(
                            requestToBeSent
                        )
                    }

                    val hasAuthentication =
                        !cookieHeader.isNullOrBlank() ||
                                !authorizationHeader.isNullOrBlank()

                    // Сначала собираем сессию. Это выполняется и для
                    // авторизованных запросов, которые не являются IDOR-кандидатами.
                    val capturedProfile = if (hasAuthentication) {
                        captureAuthenticatedProfile(
                            requestToBeSent,
                            api
                        )
                    } else {
                        null
                    }

                    val hasPotentialIdentifiers =
                        extractPathParams(url).isNotEmpty() ||
                                extractQueryParams(url).isNotEmpty() ||
                                extractJsonBodyFields(
                                    requestToBeSent.bodyToString()
                                ).isNotEmpty()

                    val isRelevantMethod = method in setOf(
                        "GET", "POST", "PUT", "PATCH", "DELETE"
                    )

                    if (
                        hasAuthentication &&
                        hasPotentialIdentifiers &&
                        isRelevantMethod &&
                        !url.contains("/NaN") &&
                        !url.contains("/undefined")
                    ) {
                        val tracked = TrackedRequest(
                            url = url,
                            method = method,
                            originalRequest = requestToBeSent,
                            pathParams = extractPathParams(url),
                            queryParams = extractQueryParams(url),
                            jsonBodyFields = extractJsonBodyFields(
                                requestToBeSent.bodyToString()
                            )
                        )

                        // Ключ включает отпечаток сессии. Один и тот же URL
                        // под разными аккаунтами должен обрабатываться повторно.
                        val sessionFingerprint =
                            capturedProfile?.sessionFingerprint.orEmpty()

                        val requestKey =
                            "${tracked.method} ${tracked.url}#$sessionFingerprint"

                        if (trackedRequestKeys.add(requestKey)) {
                            trackedRequests.add(tracked)

                            api.logging().logToOutput(
                                "[INFO] Целевой запрос сохранен: " +
                                        "${tracked.method} ${tracked.url}"
                            )

                            val sessionKey =
                                "${tracked.method} ${tracked.url}#${System.nanoTime()}"

                            val latch = CountDownLatch(1)
                            activeSessions[sessionKey] = latch

                            val currentActiveCount =
                                activeScanCount.incrementAndGet()

                            dashboard.updateQueueSize(currentActiveCount)

                            try {
                                idorExecutor.execute {
                                    try {
                                        testIdorAdvanced(api, tracked)
                                    } finally {
                                        activeSessions.remove(sessionKey)

                                        val remaining =
                                            activeScanCount.decrementAndGet()
                                                .coerceAtLeast(0)

                                        dashboard.updateQueueSize(remaining)
                                        latch.countDown()
                                    }
                                }
                            } catch (e: RejectedExecutionException) {
                                activeSessions.remove(sessionKey)

                                val remaining =
                                    activeScanCount.decrementAndGet()
                                        .coerceAtLeast(0)

                                dashboard.updateQueueSize(remaining)
                                latch.countDown()

                                api.logging().logToOutput(
                                    "[INFO] Очередь IDOR заполнена. " +
                                            "Запрос пропущен: ${tracked.url}"
                                )
                            }
                        }
                    }
                }

                return RequestToBeSentAction.continueWith(
                    requestToBeSent
                )
            }

            override fun handleHttpResponseReceived(
                responseReceived: HttpResponseReceived
            ): ResponseReceivedAction {

                if (
                    responseReceived.toolSource()
                        .isFromTool(ToolType.PROXY)
                ) {
                    val request =
                        responseReceived.initiatingRequest()

                    if (
                        !isRealtimeTransportUrl(request.url()) &&
                        responseReceived.statusCode().toInt() in 200..299
                    ) {
                        updateCapturedProfileIdentity(
                            request,
                            responseReceived.bodyToString(),
                            api
                        )
                    }
                }

                return ResponseReceivedAction.continueWith(
                    responseReceived
                )
            }
        })
    }

    // ================================================================
    // NUCLEI PREFLIGHT
    // ================================================================

    fun resetExternalToolsState() {
        nucleiUnavailableLogged = false
        extensionApi?.let(::startNucleiPreflight)
    }

    private fun startNucleiPreflight(api: MontoyaApi) {
        val generation = ++nucleiPreflightGeneration

        ScannerConfig.isNucleiAvailable = false
        dashboard.updateNucleiStatus(false)

        thread(
            name = "nuclei-preflight",
            start = true,
            isDaemon = true
        ) {
            val nucleiPath =
                ScannerConfig.nucleiExecutablePath.ifBlank {
                    "/usr/bin/nuclei"
                }

            var failureMessage: String? = null

            val available = try {
                val process = ProcessBuilder(
                    nucleiPath,
                    "-version"
                )
                    .redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .start()

                if (!process.waitFor(5, TimeUnit.SECONDS)) {
                    process.destroyForcibly()
                    failureMessage = "Превышено время ожидания проверки"
                    false
                } else {
                    process.exitValue() == 0
                }
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                failureMessage = "Проверка прервана"
                false
            } catch (e: Exception) {
                failureMessage =
                    e.message ?: e.javaClass.simpleName
                false
            }

            if (generation != nucleiPreflightGeneration) {
                return@thread
            }

            ScannerConfig.isNucleiAvailable = available

            if (!available) {
                api.logging().logToOutput(
                    "[NUCLEI] Проверка не пройдена: " +
                            (failureMessage ?: "путь или запуск недоступен") +
                            ". Путь: $nucleiPath"
                )
            } else {
                api.logging().logToOutput(
                    "[NUCLEI] Исполняемый файл доступен: $nucleiPath"
                )
            }

            dashboard.updateNucleiStatus(available)
        }
    }

    // ================================================================
    // СТАТУС И СНИМОК АУДИТА
    // ================================================================

    fun auditSnapshot(): List<AuditStep> =
        auditLog.toList()

    private fun awaitAllScansAndFinalize(api: MontoyaApi) {
        try {
            var hadActiveSessions = false
            var idleRounds = 0

            while (!Thread.currentThread().isInterrupted) {
                if (activeSessions.isNotEmpty()) {
                    hadActiveSessions = true
                    idleRounds = 0
                } else if (hadActiveSessions) {
                    idleRounds++

                    if (idleRounds >= 2) {
                        dashboard.finalizeScanStatus(
                            trackedRequests.size
                        )

                        hadActiveSessions = false
                        idleRounds = 0
                    }
                }

                Thread.sleep(200)
            }
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()

            api.logging().logToOutput(
                "[INFO] Монитор завершения сканирования остановлен"
            )
        }
    }

    // ================================================================
    // ОБЩИЕ ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ
    // ================================================================

    private fun isRealtimeTransportUrl(url: String): Boolean {
        val path = runCatching {
            java.net.URI(url).path.orEmpty().lowercase()
        }.getOrDefault("")

        return path == "/socket.io" ||
                path.startsWith("/socket.io/") ||
                path == "/engine.io" ||
                path.startsWith("/engine.io/")
    }

    private fun requestOrigin(url: String): String? =
        runCatching {
            val uri = java.net.URI(url)

            val scheme = uri.scheme?.lowercase()
                ?: return@runCatching null

            val host = uri.host?.lowercase()
                ?: return@runCatching null

            val port = if (uri.port >= 0) {
                uri.port
            } else if (scheme == "https") {
                443
            } else {
                80
            }

            "$scheme://$host:$port"
        }.getOrNull()

    private fun normalizeFieldName(name: String): String =
        name.lowercase().replace(
            Regex("[^a-z0-9]"),
            ""
        )

    private fun isIdentifierFieldName(name: String): Boolean {
        val normalized = normalizeFieldName(name)

        return normalized in identifierFieldNames ||
                normalized in identifierFieldAliases
    }

    private fun isResourceSegment(segment: String): Boolean {
        val normalized = normalizeFieldName(segment)

        val configuredSegments =
            ScannerConfig.idorResourceSegments
                .map(::normalizeFieldName)
                .toSet()

        if (normalized in configuredSegments) {
            return true
        }

        val excludedSegments = setOf(
            "api", "rest", "graphql",
            "v1", "v2", "v3",
            "auth", "login", "logout", "register",
            "search", "health", "status",
            "docs", "swagger",
            "assets", "static", "public",
            "me", "self", "whoami"
        )

        if (normalized in excludedSegments) {
            return false
        }

        return normalized.length >= 5 &&
                (
                        normalized.endsWith("s") ||
                                normalized.endsWith("items") ||
                                normalized.endsWith("records") ||
                                normalized.endsWith("resources")
                        )
    }

    // ================================================================
    // АВТОМАТИЧЕСКИЙ СБОР АВТОРИЗОВАННЫХ СЕССИЙ
    // ================================================================

    private fun calculateSessionFingerprint(
        origin: String,
        cookie: String,
        authorization: String
    ): String? {

        val sessionCookies = cookie.split(";")
            .mapNotNull { part ->
                val separator = part.indexOf("=")

                if (separator <= 0) {
                    return@mapNotNull null
                }

                val name = part.substring(0, separator).trim()
                val value = part.substring(separator + 1).trim()
                val normalized = name.lowercase()

                val isSessionCookie =
                    normalized.contains("session") ||
                            normalized.contains("token") ||
                            normalized.contains("jwt") ||
                            normalized.contains("auth") ||
                            normalized == "sid" ||
                            normalized.endsWith("sid") ||
                            normalized == "jsessionid" ||
                            normalized == "phpsessid"

                if (isSessionCookie && value.isNotBlank()) {
                    "$name=$value"
                } else {
                    null
                }
            }
            .sorted()

        val material = when {
            sessionCookies.isNotEmpty() ->
                "cookie:${sessionCookies.joinToString(";")}"

            authorization.isNotBlank() ->
                "authorization:${authorization.trim()}"

            else -> return null
        }

        val bytes = MessageDigest.getInstance("SHA-256")
            .digest(
                "$origin|$material".toByteArray(Charsets.UTF_8)
            )

        return bytes.joinToString("") {
            "%02x".format(it)
        }
    }

    private fun extractJwtIdentityMarkers(
        request: HttpRequest
    ): Set<String> {

        val tokens = mutableListOf<String>()

        val authorization = request.headerValue("Authorization")
            .orEmpty()
            .trim()
            .replace(
                Regex(
                    "^Bearer\\s+",
                    RegexOption.IGNORE_CASE
                ),
                ""
            )
            .trim()

        if (authorization.isNotBlank()) {
            tokens.add(authorization)
        }

        request.headerValue("Cookie")
            .orEmpty()
            .split(";")
            .forEach { part ->
                val separator = part.indexOf("=")

                if (separator <= 0) {
                    return@forEach
                }

                val name = part.substring(0, separator)
                    .trim()
                    .lowercase()

                val value = part.substring(separator + 1).trim()

                if (
                    name.contains("token") ||
                    name.contains("jwt") ||
                    name.contains("auth")
                ) {
                    tokens.add(value)
                }
            }

        val identityClaims = setOf(
            "sub",
            "email",
            "emailaddress",
            "username",
            "preferredusername",
            "userid",
            "uid",
            "accountid"
        )

        val result = mutableSetOf<String>()

        for (token in tokens) {
            try {
                val payload = token.split(".")
                    .getOrNull(1)
                    ?: continue

                val padded = payload + "=".repeat(
                    (4 - payload.length % 4) % 4
                )

                val decoded = Base64.getUrlDecoder()
                    .decode(padded)

                val json = ObjectMapper().readTree(
                    String(decoded, Charsets.UTF_8)
                )

                fun visit(
                    node: com.fasterxml.jackson.databind.JsonNode,
                    path: String
                ) {
                    if (node.isArray) {
                        node.forEachIndexed { index, child ->
                            visit(child, "$path[$index]")
                        }
                        return
                    }

                    if (!node.isObject) return

                    val fields = node.fields()

                    while (fields.hasNext()) {
                        val entry = fields.next()
                        val key = normalizeFieldName(entry.key)
                        val value = entry.value
                        val currentPath = "$path.${entry.key}"

                        val scopedId =
                            key == "id" &&
                                    listOf(
                                        "user",
                                        "account",
                                        "profile"
                                    ).any {
                                        path.contains(
                                            it,
                                            ignoreCase = true
                                        )
                                    }

                        if (
                            value.isValueNode &&
                            !value.isNull &&
                            (key in identityClaims || scopedId)
                        ) {
                            val marker = value.asText().trim()

                            if (
                                marker.isNotBlank() &&
                                marker != "null"
                            ) {
                                result.add(marker)
                            }
                        }

                        visit(value, currentPath)
                    }
                }

                visit(json, "$")
            } catch (_: Exception) {
                // Неподдерживаемый или непрозрачный токен пропускается.
            }
        }

        return result
    }

    private fun captureAuthenticatedProfile(
        request: HttpRequest,
        api: MontoyaApi
    ): TestAuthProfile? {

        if (!ScannerConfig.autoCaptureAuthProfiles) {
            return null
        }

        val cookie =
            request.headerValue("Cookie").orEmpty()

        val authorization =
            request.headerValue("Authorization").orEmpty()

        if (
            cookie.isBlank() &&
            authorization.isBlank()
        ) {
            return null
        }

        val origin = requestOrigin(request.url())
            ?: return null

        val fingerprint = calculateSessionFingerprint(
            origin,
            cookie,
            authorization
        ) ?: return null

        val jwtMarkers =
            extractJwtIdentityMarkers(request)

        synchronized(profileCaptureLock) {
            val currentProfiles =
                ScannerConfig.testAuthProfiles

            // Тот же пользователь с обновившимся JWT.
            val identityMatch =
                currentProfiles.firstOrNull { profile ->
                    profile.origin == origin &&
                            jwtMarkers.isNotEmpty() &&
                            profile.identityMarkers.any { existing ->
                                jwtMarkers.any {
                                    existing.equals(
                                        it,
                                        ignoreCase = true
                                    )
                                }
                            }
                }

            if (identityMatch != null) {
                val updated = identityMatch.copy(
                    cookie = cookie.ifBlank {
                        identityMatch.cookie
                    },
                    authorization = authorization.ifBlank {
                        identityMatch.authorization
                    },
                    sessionFingerprint = fingerprint,
                    identityMarkers =
                        identityMatch.identityMarkers + jwtMarkers
                )

                ScannerConfig.testAuthProfiles =
                    currentProfiles.map {
                        if (it.id == identityMatch.id) {
                            updated
                        } else {
                            it
                        }
                    }

                return updated
            }

            // Точное совпадение отпечатка.
            val fingerprintMatch =
                currentProfiles.firstOrNull {
                    it.origin == origin &&
                            it.sessionFingerprint == fingerprint
                }

            if (fingerprintMatch != null) {
                val updated = fingerprintMatch.copy(
                    cookie = cookie.ifBlank {
                        fingerprintMatch.cookie
                    },
                    authorization = authorization.ifBlank {
                        fingerprintMatch.authorization
                    },
                    identityMarkers =
                        fingerprintMatch.identityMarkers + jwtMarkers
                )

                ScannerConfig.testAuthProfiles =
                    currentProfiles.map {
                        if (it.id == fingerprintMatch.id) {
                            updated
                        } else {
                            it
                        }
                    }

                return updated
            }

            val sameOriginProfiles =
                currentProfiles.filter {
                    it.origin == origin
                }

            // Временные сессии допускаются, потому что токены могут
            // обновляться до получения идентификатора пользователя.
            if (sameOriginProfiles.size >= 12) {
                if (profileCaptureLimitLogged.add(origin)) {
                    api.logging().logToOutput(
                        "[SESSION-CAPTURE] Достигнут лимит временных " +
                                "сессий для $origin"
                    )
                }

                return null
            }

            val label = when (sameOriginProfiles.size) {
                0 -> "A"
                1 -> "B"
                2 -> "C"
                else -> "S${sameOriginProfiles.size + 1}"
            }

            val profile = TestAuthProfile(
                id = "$origin|$label|${fingerprint.take(8)}",
                displayName = "Аккаунт $label",
                cookie = cookie,
                authorization = authorization,
                identityMarkers = jwtMarkers,
                origin = origin,
                sessionFingerprint = fingerprint
            )

            ScannerConfig.testAuthProfiles =
                currentProfiles + profile

            api.logging().logToOutput(
                "[SESSION-CAPTURE] Обнаружена сессия $label для $origin. " +
                        "JWT markers: ${jwtMarkers.size}"
            )

            return profile
        }
    }

    private fun extractIdentityMarkersFromResponse(
        url: String,
        body: String
    ): Set<String> {

        val path = runCatching {
            java.net.URI(url).path.orEmpty().lowercase()
        }.getOrDefault("")

        val isIdentityEndpoint = Regex(
            """/(?:me|self|whoami|userinfo|current[-_]?user|current[-_]?account|profiles?|accounts?)(?:/|$)"""
        ).containsMatchIn(path)

        if (!isIdentityEndpoint) {
            return emptySet()
        }

        val identityFields = setOf(
            "id",
            "user_id",
            "userid",
            "uid",
            "email",
            "emailaddress",
            "username",
            "preferred_username",
            "sub",
            "account_id",
            "accountid"
        )

        return collectJsonScalarFields(
            body,
            identityFields
        )
            .filter { (fieldPath, value) ->
                val leaf = normalizeFieldName(
                    fieldPath.substringAfterLast(".")
                )

                val scopedId =
                    leaf == "id" &&
                            sensitiveOwnershipContexts.any { context ->
                                fieldPath.contains(
                                    context,
                                    ignoreCase = true
                                )
                            }

                value.isNotBlank() &&
                        value != "null" &&
                        (leaf != "id" || scopedId)
            }
            .values
            .toSet()
    }

    private fun updateCapturedProfileIdentity(
        request: HttpRequest,
        body: String,
        api: MontoyaApi
    ) {
        val profile = captureAuthenticatedProfile(
            request,
            api
        ) ?: return

        val markers = extractIdentityMarkersFromResponse(
            request.url(),
            body
        )

        if (markers.isEmpty()) return

        synchronized(profileCaptureLock) {
            val current =
                ScannerConfig.testAuthProfiles

            val identityMatch =
                current.firstOrNull { existing ->
                    existing.origin == profile.origin &&
                            existing.id != profile.id &&
                            existing.identityMarkers.any { existingMarker ->
                                markers.any {
                                    existingMarker.equals(
                                        it,
                                        ignoreCase = true
                                    )
                                }
                            }
                }

            if (identityMatch != null) {
                val merged = identityMatch.copy(
                    cookie = profile.cookie.ifBlank {
                        identityMatch.cookie
                    },
                    authorization = profile.authorization.ifBlank {
                        identityMatch.authorization
                    },
                    sessionFingerprint =
                        profile.sessionFingerprint,
                    identityMarkers =
                        identityMatch.identityMarkers + markers
                )

                ScannerConfig.testAuthProfiles =
                    current.filterNot {
                        it.id == profile.id ||
                                it.id == identityMatch.id
                    } + merged
            } else {
                ScannerConfig.testAuthProfiles =
                    current.map { existing ->
                        if (existing.id == profile.id) {
                            existing.copy(
                                identityMarkers =
                                    existing.identityMarkers + markers
                            )
                        } else {
                            existing
                        }
                    }
            }
        }
    }

    // ================================================================
    // ПАРСИНГ ПАРАМЕТРОВ
    // ================================================================

    private fun extractPathParams(
        url: String
    ): List<String> {
        val path = url.substringBefore("?")
        val results = mutableListOf<String>()

        results.addAll(
            Regex("/(\\d+)(?=/|$)")
                .findAll(path)
                .map { it.value }
                .toList()
        )

        results.addAll(
            ScannerConfig.uuidRegex
                .findAll(path)
                .map { it.value }
                .toList()
        )

        results.addAll(
            ScannerConfig.prefixedIdRegex
                .findAll(path)
                .map { it.value }
                .toList()
        )

        return results.distinct()
    }

    private fun extractQueryParams(
        url: String
    ): Map<String, String> {
        val queryPart = url.substringAfter("?", "")

        if (queryPart.isEmpty()) {
            return emptyMap()
        }

        return queryPart.split("&")
            .map { it.split("=", limit = 2) }
            .filter { it.size == 2 }
            .filter { (key, _) ->
                ScannerConfig.sensitiveFields.any { field ->
                    key.contains(
                        field,
                        ignoreCase = true
                    )
                }
            }
            .associate {
                it[0] to it[1]
            }
    }

    private fun extractJsonBodyFields(
        body: String
    ): Map<String, Any?> {
        if (body.isBlank()) {
            return emptyMap()
        }

        return try {
            val json = ObjectMapper().readTree(body)
            val fields = mutableMapOf<String, Any?>()

            if (!json.isObject) {
                return emptyMap()
            }

            json.fields().forEach { (key, value) ->
                if (
                    ScannerConfig.sensitiveFields.any { field ->
                        key.contains(
                            field,
                            ignoreCase = true
                        )
                    }
                ) {
                    fields[key] = when {
                        value.isNumber -> value.asInt()
                        value.isTextual -> value.asText()
                        value.isBoolean -> value.asBoolean()
                        else -> value.toString()
                    }
                }
            }

            fields
        } catch (_: Exception) {
            emptyMap()
        }
    }

    // ================================================================
    // ГЕНЕРАЦИЯ МУТИРОВАННЫХ ЗАПРОСОВ
    // ================================================================

    private fun candidateIdsFor(
        originalValue: String
    ): List<String> {
        val current = originalValue.trim()

        if (current.isEmpty()) {
            return emptyList()
        }

        val configuredIds =
            ScannerConfig.victimIds.toList()

        val currentNumber = current.toLongOrNull()

        if (currentNumber != null) {
            return configuredIds.mapNotNull { candidate ->
                val number = candidate.toLongOrNull()

                candidate.takeIf {
                    number != null &&
                            number != currentNumber
                }
            }.distinct()
        }

        if (ScannerConfig.uuidRegex.matches(current)) {
            return configuredIds.filter {
                it != current &&
                        ScannerConfig.uuidRegex.matches(it)
            }.distinct()
        }

        val prefixMatch = Regex(
            """^([A-Za-z][A-Za-z0-9_-]*[-_])(-?\d+)$"""
        ).matchEntire(current)

        if (prefixMatch != null) {
            val prefix = prefixMatch.groupValues[1]
            val currentSuffix =
                prefixMatch.groupValues[2].toLongOrNull()

            return configuredIds.mapNotNull { candidate ->
                val number = candidate.toLongOrNull()
                    ?: return@mapNotNull null

                if (number == currentSuffix) {
                    null
                } else {
                    "$prefix$number"
                }
            }.distinct()
        }

        return emptyList()
    }

    private fun pathBounds(
        url: String
    ): Pair<Int, Int>? {
        val schemeEnd = url.indexOf("://")

        val pathStart = if (schemeEnd >= 0) {
            val slash = url.indexOf("/", schemeEnd + 3)

            if (slash < 0) {
                return null
            }

            slash
        } else {
            0
        }

        val queryIndex = url.indexOf('?', pathStart)
            .takeIf { it >= 0 }
            ?: url.length

        val fragmentIndex = url.indexOf('#', pathStart)
            .takeIf { it >= 0 }
            ?: url.length

        return pathStart to minOf(
            queryIndex,
            fragmentIndex
        )
    }

    private fun extractScopedPathIdentifiers(
        url: String
    ): List<ScopedPathIdentifier> {
        val (start, end) = pathBounds(url)
            ?: return emptyList()

        val segments = url.substring(start, end)
            .split("/")

        return segments.mapIndexedNotNull { index, value ->
            if (index == 0 || value.isBlank()) {
                return@mapIndexedNotNull null
            }

            val resource = segments[index - 1].lowercase()

            if (
                isResourceSegment(resource) &&
                candidateIdsFor(value).isNotEmpty()
            ) {
                ScopedPathIdentifier(
                    segmentIndex = index,
                    resourceSegment = resource,
                    value = value
                )
            } else {
                null
            }
        }
    }

    private fun replacePathSegment(
        url: String,
        segmentIndex: Int,
        replacement: String
    ): String {
        val (start, end) = pathBounds(url)
            ?: return url

        val segments = url.substring(start, end)
            .split("/")
            .toMutableList()

        if (segmentIndex !in segments.indices) {
            return url
        }

        segments[segmentIndex] = replacement

        return url.substring(0, start) +
                segments.joinToString("/") +
                url.substring(end)
    }

    private fun generateMutatedRequests(
        original: HttpRequest,
        tracked: TrackedRequest
    ): List<Pair<String, HttpRequest>> {

        val mutations =
            mutableListOf<Pair<String, HttpRequest>>()

        val requestMethod = original.method().uppercase()

        // Операции записи отключены по умолчанию.
        if (
            !ScannerConfig.enableStateChangingMutations &&
            requestMethod in setOf(
                "POST", "PUT", "PATCH", "DELETE"
            )
        ) {
            return emptyList()
        }

        // Path parameters.
        for (
        candidate in extractScopedPathIdentifiers(
            original.url()
        )
        ) {
            for (
            victimId in candidateIdsFor(candidate.value)
            ) {
                val mutatedUrl = replacePathSegment(
                    original.url(),
                    candidate.segmentIndex,
                    victimId
                )

                if (mutatedUrl == original.url()) {
                    continue
                }

                val mutationDesc =
                    "PathParam: /${candidate.value} -> /$victimId"

                mutations.add(
                    mutationDesc to original.withPath(mutatedUrl)
                )
            }
        }

        // Query parameters.
        for ((key, value) in tracked.queryParams) {
            if (!isIdentifierFieldName(key)) {
                continue
            }

            for (victimId in candidateIdsFor(value)) {
                val urlParts = original.url()
                    .split("?", limit = 2)

                if (urlParts.size < 2) {
                    continue
                }

                val query = urlParts[1]

                val newQueryParams =
                    query.split("&").map { rawParam ->
                        val kv = rawParam.split(
                            "=",
                            limit = 2
                        )

                        if (
                            kv.size == 2 &&
                            kv[0] == key &&
                            kv[1] == value
                        ) {
                            "$key=$victimId"
                        } else {
                            rawParam
                        }
                    }.joinToString("&")

                if (newQueryParams == query) {
                    continue
                }

                val newUrl =
                    "${urlParts[0]}?$newQueryParams"

                mutations.add(
                    "QueryParam: $key=$value -> $key=$victimId" to
                            original.withPath(newUrl)
                )
            }
        }

        // JSON body.
        val originalBody = original.bodyToString()

        if (originalBody.isNotBlank()) {
            try {
                val mapper = ObjectMapper()
                val originalNode =
                    mapper.readTree(originalBody) as? ObjectNode

                if (originalNode != null) {
                    for ((key, value) in tracked.jsonBodyFields) {
                        if (!isIdentifierFieldName(key)) {
                            continue
                        }

                        val originalValue = value?.toString()
                            ?.takeIf { it.isNotBlank() }
                            ?: continue

                        for (victimId in candidateIdsFor(originalValue)) {
                            val mutationNode =
                                mapper.readTree(originalBody) as? ObjectNode
                                    ?: continue

                            when (value) {
                                is Int -> {
                                    mutationNode.put(
                                        key,
                                        victimId.toIntOrNull()
                                            ?: continue
                                    )
                                }

                                is Long -> {
                                    mutationNode.put(
                                        key,
                                        victimId.toLongOrNull()
                                            ?: continue
                                    )
                                }

                                is String -> {
                                    mutationNode.put(
                                        key,
                                        victimId
                                    )
                                }

                                else -> continue
                            }

                            mutations.add(
                                "JsonBody: $key -> $victimId" to
                                        original.withBody(
                                            mapper.writeValueAsString(
                                                mutationNode
                                            )
                                        )
                            )
                        }
                    }
                }
            } catch (_: Exception) {
                // Некорректное JSON-тело пропускается.
            }
        }

        // Identity headers.
        for (headerName in ScannerConfig.idorIdentityHeaders) {
            val originalValue =
                original.headerValue(headerName)
                    .orEmpty()
                    .trim()

            if (originalValue.isEmpty()) {
                continue
            }

            for (victimId in candidateIdsFor(originalValue)) {
                val mutatedRequest =
                    original.withUpdatedHeader(
                        headerName,
                        victimId
                    )

                mutations.add(
                    "Header: $headerName -> $victimId" to
                            mutatedRequest
                )
            }
        }

        return mutations
    }

    // ================================================================
    // ОТПРАВКА HTTP-ЗАПРОСОВ
    // ================================================================

    private fun prepareModifiedRequest(
        original: HttpRequest,
        newCookieValue: String
    ): HttpRequest =
        original
            .withRemovedHeader("If-None-Match")
            .withRemovedHeader("If-Modified-Since")
            .withUpdatedHeader("Cache-Control", "no-cache")
            .withUpdatedHeader("Pragma", "no-cache")
            .withUpdatedHeader("Cookie", newCookieValue)

    private fun sendRequest(
        api: MontoyaApi,
        request: HttpRequest
    ): HttpResponse =
        api.http().sendRequest(request).response()

    private fun applyProfileCredentials(
        original: HttpRequest,
        profile: TestAuthProfile
    ): HttpRequest {

        var request = original
            .withRemovedHeader("Cookie")
            .withRemovedHeader("Authorization")
            .withRemovedHeader("If-None-Match")
            .withRemovedHeader("If-Modified-Since")
            .withUpdatedHeader("Cache-Control", "no-cache")
            .withUpdatedHeader("Pragma", "no-cache")

        if (profile.cookie.isNotBlank()) {
            request = request.withHeader(
                "Cookie",
                profile.cookie
            )
        }

        if (profile.authorization.isNotBlank()) {
            request = request.withHeader(
                "Authorization",
                profile.authorization
            )
        }

        return request
    }

    // ================================================================
    // JSON-ПАРСИНГ
    // ================================================================

    private fun isJsonResponse(
        response: HttpResponse,
        body: String
    ): Boolean {
        val mimeType =
            response.headerValue("Content-Type")
                ?.substringBefore(";")
                ?.trim()
                ?.lowercase()

        if (mimeType != null) {
            return mimeType == "application/json" ||
                    mimeType.endsWith("+json")
        }

        val trimmedBody = body.trimStart()

        return trimmedBody.startsWith("{") ||
                trimmedBody.startsWith("[")
    }

    private fun collectJsonScalarFields(
        body: String,
        selectedFields: Set<String>
    ): Map<String, String> {
        if (body.isBlank()) {
            return emptyMap()
        }

        return try {
            val root = ObjectMapper().readTree(body)
            val result = mutableMapOf<String, String>()

            val normalizedFields =
                selectedFields.map(::normalizeFieldName).toSet()

            fun visit(
                node: com.fasterxml.jackson.databind.JsonNode,
                path: String
            ) {
                when {
                    node.isObject -> {
                        val iterator = node.fields()

                        while (iterator.hasNext()) {
                            val entry = iterator.next()
                            val key = entry.key
                            val value = entry.value
                            val currentPath = "$path.$key"

                            if (
                                normalizeFieldName(key) in normalizedFields &&
                                value.isValueNode &&
                                !value.isNull
                            ) {
                                val scalarValue =
                                    value.asText()

                                if (
                                    scalarValue.isNotBlank() &&
                                    scalarValue != "null"
                                ) {
                                    result[currentPath] = scalarValue
                                }
                            }

                            visit(value, currentPath)
                        }
                    }

                    node.isArray -> {
                        node.forEachIndexed { index, child ->
                            visit(
                                child,
                                "$path[$index]"
                            )
                        }
                    }
                }
            }

            visit(root, "$")

            result
        } catch (_: Exception) {
            emptyMap()
        }
    }

    private fun collectOwnershipFields(
        body: String
    ): Map<String, String> {

        val result = collectJsonScalarFields(
            body,
            ScannerConfig.ownershipFieldNames
        ).toMutableMap()

        val nestedIds = collectJsonScalarFields(
            body,
            setOf("id")
        )

        for ((path, value) in nestedIds) {
            val normalizedPath = normalizeFieldName(path)

            if (
                sensitiveOwnershipContexts.any { context ->
                    normalizedPath.contains(context)
                }
            ) {
                result[path] = value
            }
        }

        return result
    }

    private fun createProfileSnapshot(
        profile: TestAuthProfile,
        request: HttpRequest,
        response: HttpResponse,
        body: String
    ): ProfileResourceSnapshot {

        val contentType =
            response.headerValue("Content-Type")
                ?.substringBefore(";")
                ?.trim()
                ?.lowercase()

        return ProfileResourceSnapshot(
            profileId = profile.id,
            profileName = profile.displayName,
            url = request.url(),
            statusCode = response.statusCode().toInt(),
            contentType = contentType,
            ownershipFields = collectOwnershipFields(body),
            resourceIdentifiers = collectJsonScalarFields(
                body,
                ScannerConfig.resourceIdentifierFields
            ),
            sensitiveFields = collectJsonScalarFields(
                body,
                ScannerConfig.sensitiveDataFields
            ),
            request = request
        )
    }

    // ================================================================
    // CROSS-ACCOUNT IDOR
    // ================================================================

    private fun hasSharedResourceAndSensitiveData(
        owner: ProfileResourceSnapshot,
        accessor: ProfileResourceSnapshot
    ): Boolean {

        val sameResource =
            owner.resourceIdentifiers.any { (path, value) ->
                value.isNotBlank() &&
                        accessor.resourceIdentifiers[path]
                            ?.equals(
                                value,
                                ignoreCase = true
                            ) == true
            }

        val sameSensitiveData =
            owner.sensitiveFields.any { (path, value) ->
                value.isNotBlank() &&
                        accessor.sensitiveFields[path]
                            ?.equals(
                                value,
                                ignoreCase = true
                            ) == true
            }

        return sameResource && sameSensitiveData
    }

    private fun isCrossAccountCandidate(
        tracked: TrackedRequest
    ): Boolean {

        if (!tracked.method.equals("GET", ignoreCase = true)) {
            return false
        }

        val isPublic =
            ScannerConfig.publicEndpoints.any {
                tracked.url.contains(
                    it,
                    ignoreCase = true
                )
            }

        if (isPublic) {
            return false
        }

        val hasPathIdentifier =
            extractScopedPathIdentifiers(
                tracked.url
            ).isNotEmpty()

        val hasQueryIdentifier =
            tracked.queryParams.keys.any(
                ::isIdentifierFieldName
            )

        return hasPathIdentifier || hasQueryIdentifier
    }

    private fun addCrossAccountFinding(
        api: MontoyaApi,
        tracked: TrackedRequest,
        owner: ProfileResourceSnapshot,
        accessor: ProfileResourceSnapshot,
        confirmedPath: String?,
        sharedSensitiveData: Boolean
    ) {
        val confirmed = confirmedPath != null

        val findingType =
            if (confirmed) "IDOR Confirmed" else "IDOR Potential"

        val severity =
            if (confirmed) "High" else "Medium"

        val vector =
            "Cross-account: ${accessor.profileId} -> ${owner.profileId}"

        val details = buildString {
            appendLine(
                if (confirmed) {
                    "[CONFIRMED IDOR]"
                } else {
                    "[POTENTIAL IDOR]"
                }
            )

            appendLine("URL: ${tracked.url}")
            appendLine("Method: GET")
            if (confirmed) {
                appendLine("Resource owner profile: ${owner.profileName}")
            } else {
                appendLine(
                    "Reference profile: ${owner.profileName} " +
                            "(ownership not conclusively established)"
                )
            }
            appendLine("Accessing profile: ${accessor.profileName}")
            appendLine("HTTP status: ${accessor.statusCode}")

            if (confirmed) {
                appendLine("Ownership field: $confirmedPath")
                appendLine(
                    "The accessing profile received the ownership marker " +
                            "observed in the owner's response."
                )
            } else {
                appendLine(
                    "The accessing profile received matching resource " +
                            "identifier and sensitive field values."
                )
                appendLine(
                    "Ownership could not be conclusively identified. " +
                            "Manual verification is required."
                )
            }

            appendLine(
                "Sensitive data match: $sharedSensitiveData"
            )
        }.trimEnd()

        dashboard.addFinding(
            VulnerabilityFinding(
                url = tracked.url,
                type = findingType,
                severity = severity,
                details = details,
                request = accessor.request,
                successfulVectors = listOf(vector),
                statusCode = accessor.statusCode,
                responseDiff = null,
                victimIdReflected = false,
                sensitiveDataFound = sharedSensitiveData
            )
        )

        api.logging().logToOutput(
            "[IDOR-CROSS-ACCOUNT] $findingType | " +
                    "Owner: ${owner.profileId} | " +
                    "Accessor: ${accessor.profileId} | " +
                    "URL: ${tracked.url}"
        )
    }

    private fun testCrossAccountAccess(
        api: MontoyaApi,
        tracked: TrackedRequest,
        requestTemplate: HttpRequest
    ) {
        if (!ScannerConfig.crossAccountIdorEnabled) {
            return
        }

        if (!isCrossAccountCandidate(tracked)) {
            return
        }

        val targetOrigin =
            requestOrigin(tracked.url)
                ?: return

        val profiles =
            ScannerConfig.testAuthProfiles
                .toList()
                .filter { profile ->
                    profile.origin == targetOrigin &&
                            profile.isConfigured
                }

        if (profiles.size < 2) {
            api.logging().logToOutput(
                "[IDOR-CROSS-ACCOUNT] Проверка пропущена: " +
                        "недостаточно настроенных профилей."
            )
            return
        }

        val snapshots =
            mutableListOf<ProfileResourceSnapshot>()

        for (profile in profiles) {
            try {
                val profileRequest =
                    applyProfileCredentials(
                        requestTemplate,
                        profile
                    )

                val response = sendRequest(
                    api,
                    profileRequest
                )

                val body = response.bodyToString()

                val authorizationToken = profile.authorization
                    .trim()
                    .replace(
                        Regex("^Bearer\\s+", RegexOption.IGNORE_CASE),
                        ""
                    )
                    .trim()

                val cookieToken = profile.cookie
                    .split(";")
                    .firstOrNull {
                        it.substringBefore("=")
                            .trim()
                            .equals("token", ignoreCase = true)
                    }
                    ?.substringAfter("=")
                    ?.trim()
                    .orEmpty()

                val credentialsMatch =
                    authorizationToken.isNotBlank() &&
                            cookieToken.isNotBlank() &&
                            authorizationToken == cookieToken

                val bodyHint = body
                    .take(180)
                    .replace(Regex("[\\r\\n]+"), " ")
                    .replace(
                        Regex("""eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"""),
                        "[JWT]"
                    )

                api.logging().logToOutput(
                    "[CROSS-AUTH-DIAG] " +
                            "Profile: ${profile.displayName} | " +
                            "Bearer present: ${authorizationToken.isNotBlank()} | " +
                            "Cookie token present: ${cookieToken.isNotBlank()} | " +
                            "Credentials match: $credentialsMatch | " +
                            "HTTP: ${response.statusCode()} | " +
                            "Response: $bodyHint" +
                            "Request Authorization present: | " +
                            "${!profileRequest.headerValue("Authorization").isNullOrBlank()}"
                )

                if (!isJsonResponse(response, body)) {
                    continue
                }

                snapshots.add(
                    createProfileSnapshot(
                        profile = profile,
                        request = profileRequest,
                        response = response,
                        body = body
                    )
                )
            } catch (e: Exception) {
                api.logging().logToOutput(
                    "[IDOR-CROSS-ACCOUNT] Ошибка запроса профиля " +
                            "${profile.displayName}: " +
                            e.javaClass.simpleName
                )
            }
        }

        if (snapshots.size < 2) {
            return
        }

        val snapshotSummary = snapshots.joinToString(" | ") { snapshot ->
            "${snapshot.profileName}: " +
                    "HTTP=${snapshot.statusCode}, " +
                    "ownershipFields=${snapshot.ownershipFields.keys}, " +
                    "resourceIdentifiers=${snapshot.resourceIdentifiers.keys}, " +
                    "sensitiveFields=${snapshot.sensitiveFields.keys}"
        }

        api.logging().logToOutput(
            "[IDOR-CROSS-ACCOUNT] Snapshot summary: " +
                    if (snapshotSummary.isBlank()) {
                        "JSON snapshots отсутствуют"
                    } else {
                        snapshotSummary
                    }
        )

        val markerOwners =
            profiles.flatMap { profile ->
                profile.identityMarkers.map { marker ->
                    marker.trim().lowercase() to profile.id
                }
            }
                .filter { it.first.isNotBlank() }
                .groupBy(
                    keySelector = { it.first },
                    valueTransform = { it.second }
                )
                .filterValues { owners ->
                    owners.distinct().size == 1
                }
                .mapValues { (_, owners) ->
                    owners.first()
                }

        val successfulSnapshots =
            snapshots.filter {
                it.statusCode in 200..299
            }

        for (ownerSnapshot in successfulSnapshots) {
            val ownOwnershipEvidence =
                ownerSnapshot.ownershipFields
                    .filterValues { value ->
                        markerOwners[value.trim().lowercase()] ==
                                ownerSnapshot.profileId
                    }

            for (accessorSnapshot in successfulSnapshots) {
                if (
                    accessorSnapshot.profileId ==
                    ownerSnapshot.profileId
                ) {
                    continue
                }

                // Проверяем, что оба профиля получили один и тот же ресурс.
                val sameResource =
                    ownerSnapshot.resourceIdentifiers.any { (path, value) ->
                        value.isNotBlank() &&
                                accessorSnapshot.resourceIdentifiers[path]
                                    ?.equals(
                                        value,
                                        ignoreCase = true
                                    ) == true
                    }

                if (!sameResource) {
                    continue
                }

                // Сравниваем значения чувствительных полей.
                val sharedSensitiveData =
                    ownerSnapshot.sensitiveFields.any { (path, value) ->
                        value.isNotBlank() &&
                                accessorSnapshot.sensitiveFields[path]
                                    ?.equals(
                                        value,
                                        ignoreCase = true
                                    ) == true
                    }

                // Подтверждение возможно только при совпадении ресурса
                // и доказанного маркера его владельца.
                val confirmedPath =
                    ownOwnershipEvidence.entries
                        .firstOrNull { (path, ownerMarker) ->
                            accessorSnapshot.ownershipFields[path]
                                ?.trim()
                                ?.equals(
                                    ownerMarker.trim(),
                                    ignoreCase = true
                                ) == true
                        }
                        ?.key

                if (confirmedPath != null) {
                    addCrossAccountFinding(
                        api = api,
                        tracked = tracked,
                        owner = ownerSnapshot,
                        accessor = accessorSnapshot,
                        confirmedPath = confirmedPath,
                        sharedSensitiveData = sharedSensitiveData
                    )

                    continue
                }

                // Если ресурс и чувствительные данные совпали,
                // но владелец не установлен однозначно — только Potential.
                if (sharedSensitiveData) {
                    addCrossAccountFinding(
                        api = api,
                        tracked = tracked,
                        owner = ownerSnapshot,
                        accessor = accessorSnapshot,
                        confirmedPath = null,
                        sharedSensitiveData = true
                    )
                }
            }
        }
    }

    // ================================================================
    // АНАЛИЗ ОТВЕТОВ
    // ================================================================

    private fun levenshteinDistance(
        s1: String,
        s2: String
    ): Int {
        if (s1 == s2) {
            return 0
        }

        val first =
            if (s1.length <= s2.length) s1 else s2

        val second =
            if (s1.length <= s2.length) s2 else s1

        var previous =
            IntArray(first.length + 1) { it }

        var current =
            IntArray(first.length + 1)

        for (i in 1..second.length) {
            current[0] = i

            for (j in 1..first.length) {
                val cost =
                    if (second[i - 1] == first[j - 1]) 0 else 1

                current[j] = minOf(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + cost
                )
            }

            val temp = previous
            previous = current
            current = temp
        }

        return previous[first.length]
    }

    private fun stripDynamicFields(
        jsonString: String
    ): String {
        return try {
            val mapper = ObjectMapper()
            val node = mapper.readTree(jsonString)

            val dynamicKeys = listOf(
                "timestamp", "time", "date",
                "csrf", "token", "nonce", "requestId"
            )

            fun removeKeys(
                n: com.fasterxml.jackson.databind.JsonNode
            ) {
                if (n.isObject) {
                    val objectNode = n as ObjectNode

                    val fieldNames =
                        objectNode.fieldNames()
                            .asSequence()
                            .toList()

                    for (fieldName in fieldNames) {
                        if (
                            dynamicKeys.any {
                                fieldName.contains(
                                    it,
                                    ignoreCase = true
                                )
                            }
                        ) {
                            objectNode.remove(fieldName)
                        } else {
                            removeKeys(
                                objectNode.get(fieldName)
                            )
                        }
                    }
                } else if (n.isArray) {
                    n.forEach {
                        removeKeys(it)
                    }
                }
            }

            removeKeys(node)

            mapper.writeValueAsString(node)
        } catch (_: Exception) {
            jsonString
        }
    }

    private fun checkResponseForLeaks(
        body: String,
        statusCode: Int = 0
    ): ResponseCheckResult {

        val lower = body.lowercase()

        if (statusCode == 401 || statusCode == 403) {
            try {
                val json = ObjectMapper().readTree(body)

                if (
                    json.has("user") &&
                    (
                            json.get("user").has("id") ||
                                    json.get("user").has("email")
                            )
                ) {
                    return ResponseCheckResult.ERROR_GENERIC
                }

                if (
                    json.has("id") &&
                    json.has("email")
                ) {
                    return ResponseCheckResult.ERROR_GENERIC
                }

                if (
                    json.has("error") &&
                    json.has("message")
                ) {
                    return ResponseCheckResult.ERROR_GENERIC
                }
            } catch (_: Exception) {
                // Продолжаем проверку нестандартного ответа.
            }
        }

        val configuredKeywords =
            ScannerConfig.infoLeakKeywords.toList()

        val hasStrictLeakSignature =
            strictInfoLeakPatterns.any { pattern ->
                pattern.findAll(body).any { match ->
                    configuredKeywords.any { keyword ->
                        val normalizedKeyword =
                            keyword.replace("\\\\", "\\")

                        match.value.contains(
                            normalizedKeyword,
                            ignoreCase = true
                        )
                    }
                }
            }

        if (hasStrictLeakSignature) {
            return ResponseCheckResult.INFO_LEAK
        }

        val genericErrors =
            ScannerConfig.genericErrors.toList()

        if (
            genericErrors.any {
                lower.contains(it.lowercase())
            }
        ) {
            return ResponseCheckResult.ERROR_GENERIC
        }

        return ResponseCheckResult.SAFE
    }

    private fun extractVictimIdFromMutation(
        mutationType: String
    ): String {
        val rawValue =
            mutationType.substringAfterLast("->", "").trim()

        if (rawValue.isEmpty()) {
            return ""
        }

        val candidate = rawValue
            .substringAfterLast("=")
            .trim()
            .removePrefix("/")
            .trim()

        return ScannerConfig.victimIds.firstOrNull {
            it.isNotBlank() && it == candidate
        }.orEmpty()
    }

    fun analyzeIdorResponse(
        originalMethod: String,
        victimId: String,
        baselineResponse: HttpResponse,
        mutatedResponse: HttpResponse,
        config: ScannerConfig
    ): IdorAnalysisResult {

        val status =
            mutatedResponse.statusCode().toInt()

        val mutatedBody =
            mutatedResponse.bodyToString()

        val method =
            originalMethod.uppercase()

        val genericErrors =
            config.genericErrors.toSet()

        fun buildDetails(
            verdict: IdorVerdict,
            diffPct: Double = 0.0,
            victimReflected: Boolean = false,
            sensitiveFound: Boolean = false,
            explanation: String
        ) = """
            [${verdict.label}]
            Status Code: $status
            Method: $method
            Response Diff: ${"%.1f".format(diffPct)}%
            Victim ID Reflected: $victimReflected
            Sensitive Data Found: $sensitiveFound
            $explanation
        """.trimIndent()

        fun result(
            verdict: IdorVerdict,
            victim: Boolean = false,
            sensitive: Boolean = false,
            diff: Double = 0.0,
            explanation: String
        ) = IdorAnalysisResult(
            verdict = verdict,
            statusCode = status,
            containsVictimId = victim,
            containsSensitiveData = sensitive,
            similarityPercentage = diff,
            detailsMessage = buildDetails(
                verdict,
                diff,
                victim,
                sensitive,
                explanation
            )
        )

        if (status in setOf(401, 403, 404)) {
            return result(
                IdorVerdict.SafeDenied,
                explanation =
                    "Сервер отклонил мутированный запрос (HTTP $status)."
            )
        }

        if (
            method in setOf(
                "POST", "PUT", "PATCH", "DELETE"
            )
        ) {
            return result(
                IdorVerdict.FalsePositive,
                explanation =
                    "Ответ на операцию записи сам по себе не подтверждает " +
                            "изменение чужого объекта."
            )
        }

        if (method != "GET" || status !in 200..299) {
            return result(
                IdorVerdict.FalsePositive,
                explanation =
                    "Комбинация метода и статуса не позволяет сделать вывод об IDOR."
            )
        }

        if (victimId.isBlank()) {
            return result(
                IdorVerdict.FalsePositive,
                explanation =
                    "Не удалось извлечь подставленный идентификатор."
            )
        }

        val lowerBody =
            mutatedBody.lowercase()

        if (
            genericErrors.any {
                lowerBody.contains(it.lowercase())
            }
        ) {
            return result(
                IdorVerdict.SafeDenied,
                explanation =
                    "Тело ответа содержит признаки отказа или стандартной ошибки."
            )
        }

        val baselineBody =
            baselineResponse.bodyToString()

        val baselineIdentifiers =
            collectJsonScalarFields(
                baselineBody,
                identifierFieldNames
            )

        val mutatedIdentifiers =
            collectJsonScalarFields(
                mutatedBody,
                identifierFieldNames
            )

        val containsVictimId =
            mutatedIdentifiers.any { (path, value) ->
                value == victimId &&
                        baselineIdentifiers[path] != value
            }

        val sensitiveFieldNames =
            config.sensitiveDataFields.toSet()

        val baselineSensitive =
            collectJsonScalarFields(
                baselineBody,
                sensitiveFieldNames
            )

        val mutatedSensitive =
            collectJsonScalarFields(
                mutatedBody,
                sensitiveFieldNames
            )

        val containsSensitiveData =
            mutatedSensitive.any { (path, value) ->
                value.isNotBlank() &&
                        baselineSensitive[path] != value
            }

        val normalizedBaseline =
            stripDynamicFields(baselineBody)

        val normalizedMutated =
            stripDynamicFields(mutatedBody)

        val distance =
            levenshteinDistance(
                normalizedBaseline,
                normalizedMutated
            )

        val diffPercentage =
            distance.toDouble() /
                    maxOf(
                        normalizedBaseline.length,
                        normalizedMutated.length,
                        1
                    ) * 100.0

        if (
            containsVictimId &&
            containsSensitiveData
        ) {
            return result(
                verdict = IdorVerdict.MediumPotential,
                victim = true,
                sensitive = true,
                diff = diffPercentage,
                explanation =
                    "Обнаружены два признака: подставленный идентификатор " +
                            "и изменение значения чувствительного поля. " +
                            "Принадлежность объекта другой учётной записи " +
                            "нужно проверить отдельно."
            )
        }

        return result(
            verdict = IdorVerdict.FalsePositive,
            victim = containsVictimId,
            sensitive = containsSensitiveData,
            diff = diffPercentage,
            explanation =
                "Ответ отличается от baseline, но этого недостаточно " +
                        "для подтверждения IDOR."
        )
    }

    // ================================================================
    // АГРЕГАЦИЯ IDOR
    // ================================================================

    private fun IdorVerdict.isVulnerable(): Boolean =
        when (this) {
            IdorVerdict.CriticalModification,
            IdorVerdict.HighExposure,
            IdorVerdict.MediumPotential -> true

            else -> false
        }

    fun generateStructuredDetails(
        finding: VulnerabilityFinding,
        analysisResults: List<Pair<String, IdorAnalysisResult>>,
        totalTested: Int = analysisResults.size
    ): String {

        val severityRank = mapOf(
            "Critical" to 4,
            "High" to 3,
            "Medium" to 2,
            "Low" to 1,
            "Info" to 0
        )

        val best =
            analysisResults.maxByOrNull {
                (severityRank[it.second.verdict.severity] ?: 0) *
                        1000 +
                        it.second.similarityPercentage.toInt()
            }?.second

        return buildString {
            appendLine("=== IDOR FINDING ===")
            appendLine(
                best?.verdict?.label
                    ?: "Verdict: ${finding.type} (${finding.severity})"
            )
            appendLine("Severity: ${finding.severity}")
            appendLine("URL: ${finding.url}")
            appendLine()

            appendLine(
                "-- Evidence Vectors Preview (${finding.successfulVectors.size}) --"
            )

            if (finding.successfulVectors.isEmpty()) {
                appendLine("(none)")
            } else {
                finding.successfulVectors
                    .take(3)
                    .forEach {
                        appendLine("* $it")
                    }

                val totalHits =
                    analysisResults.size.coerceAtLeast(
                        finding.successfulVectors.size
                    )

                if (totalHits > 3) {
                    appendLine(
                        "... and ${totalHits - 3} more vectors"
                    )
                }
            }

            appendLine()
            appendLine("-- Statistics --")
            appendLine("Total Tested: $totalTested")
            appendLine("Evidence Hits: ${analysisResults.size}")

            appendLine(
                "Max Response Diff: ${
                    best?.let {
                        "%.1f".format(it.similarityPercentage) + "%"
                    } ?: "N/A"
                }"
            )

            appendLine(
                "Victim ID Reflected: ${finding.victimIdReflected}"
            )

            appendLine(
                "Sensitive Data Found: ${finding.sensitiveDataFound}"
            )

            appendLine()
            appendLine("-- Analysis --")

            val message =
                best?.detailsMessage.orEmpty()

            appendLine(
                message.lines()
                    .dropWhile { line ->
                        line.startsWith("[") ||
                                line.startsWith("Status Code:") ||
                                line.startsWith("Method:") ||
                                line.startsWith("Response Diff:") ||
                                line.startsWith("Victim ID Reflected:") ||
                                line.startsWith("Sensitive Data Found:")
                    }
                    .joinToString("\n")
                    .trim()
            )
        }.trimEnd()
    }

    fun rebuildDetailsFromFinding(
        finding: VulnerabilityFinding,
        allSuccessfulVectors: List<String>,
        verdictLabel: String? = null
    ): String {

        val displayVectors =
            allSuccessfulVectors.take(3)

        val diffText =
            finding.responseDiff?.let {
                "%.1f".format(it)
            } ?: "N/A"

        val identical =
            finding.responseDiff != null &&
                    finding.responseDiff <=
                    100.0 -
                    IdorAnalysisResult.IDENTICAL_SIMILARITY_THRESHOLD_PERCENT

        return buildString {
            appendLine("=== IDOR FINDING ===")

            appendLine(
                verdictLabel
                    ?: finding.details.lineSequence()
                        .firstOrNull { it.startsWith("[") }
                    ?: "Verdict: ${finding.type} (${finding.severity})"
            )

            appendLine("Severity: ${finding.severity}")
            appendLine("URL: ${finding.url}")
            appendLine()

            appendLine(
                "-- Evidence Vectors Preview (${allSuccessfulVectors.size}) --"
            )

            if (displayVectors.isEmpty()) {
                appendLine("(none)")
            } else {
                displayVectors.forEach {
                    appendLine("* $it")
                }

                if (allSuccessfulVectors.size > 3) {
                    appendLine(
                        "... and ${allSuccessfulVectors.size - 3} more vectors"
                    )
                }
            }

            appendLine()
            appendLine("-- Statistics --")
            appendLine("Total Tested: N/A")
            appendLine("Evidence Hits: ${allSuccessfulVectors.size}")

            appendLine(
                "Max Response Diff: $diffText" +
                        if (finding.responseDiff != null) "%" else ""
            )

            appendLine(
                "Victim ID Reflected: ${finding.victimIdReflected}"
            )

            appendLine(
                "Sensitive Data Found: ${finding.sensitiveDataFound}"
            )

            appendLine()
            appendLine("-- Analysis --")

            appendLine(
                if (identical) {
                    "Ответы практически идентичны. Возможен False Positive."
                } else if (finding.responseDiff != null) {
                    "Ответ отличается от baseline на $diffText%. " +
                            "Метрика различия сама по себе не подтверждает IDOR."
                } else {
                    "Метрика различия ответов недоступна."
                }
            )
        }.trimEnd()
    }

    // ================================================================
    // INFO DISCLOSURE
    // ================================================================

    private fun addInfoDisclosureFinding(
        api: MontoyaApi,
        tracked: TrackedRequest,
        request: HttpRequest,
        statusCode: Int,
        successfulVectors: List<String>
    ) {
        val uniqueVectors =
            successfulVectors.distinct()

        val preview =
            uniqueVectors.take(3)

        val details =
            if (uniqueVectors.isEmpty()) {
                "Пассивный анализ: обнаружены потенциальные маркеры, " +
                        "активная мутация не применялась."
            } else {
                buildString {
                    append(
                        "Ответ содержит признаки утечки при мутации: "
                    )

                    append(
                        preview.joinToString(", ")
                    )

                    if (uniqueVectors.size > 3) {
                        append(
                            " ... и ещё ${uniqueVectors.size - 3} векторов"
                        )
                    }
                }
            }

        if (loggedInfoLeaks.add(tracked.url)) {
            api.logging().logToOutput(
                "[!] НАЙДЕНА УТЕЧКА ИНФОРМАЦИИ: ${tracked.url}"
            )
        }

        dashboard.addFinding(
            VulnerabilityFinding(
                url = tracked.url,
                type = "Info Disclosure",
                severity = "Medium",
                details = details,
                request = request,
                statusCode = statusCode,
                successfulVectors = preview
            )
        )
    }

    // ================================================================
    // ОСНОВНОЙ IDOR-СКАНЕР
    // ================================================================

    private fun testIdorAdvanced(
        api: MontoyaApi,
        tracked: TrackedRequest
    ) {
        var scanStatusStarted = false

        val scanId =
            "${tracked.method} ${tracked.url}#${System.nanoTime()}"

        try {
            val cleanOriginalRequest =
                tracked.originalRequest
                    .withRemovedHeader("If-None-Match")
                    .withRemovedHeader("If-Modified-Since")
                    .withUpdatedHeader("Cache-Control", "no-cache")

            val originalResponse =
                sendRequest(
                    api,
                    cleanOriginalRequest
                )

            val baselineLeakDetected =
                checkResponseForLeaks(
                    originalResponse.bodyToString(),
                    originalResponse.statusCode().toInt()
                ) == ResponseCheckResult.INFO_LEAK

            val targetOrigin = requestOrigin(tracked.url)

            val originProfiles =
                if (targetOrigin != null) {
                    ScannerConfig.testAuthProfiles.filter { profile ->
                        profile.origin == targetOrigin &&
                                profile.isConfigured
                    }
                } else {
                    emptyList()
                }

            val identityReadyProfiles =
                originProfiles.count { profile ->
                    profile.identityMarkers.any { marker ->
                        marker.isNotBlank()
                    }
                }

            val crossAccountCandidate =
                isCrossAccountCandidate(tracked)

            api.logging().logToOutput(
                "[IDOR-CROSS-ACCOUNT] " +
                        "Enabled: ${ScannerConfig.crossAccountIdorEnabled} | " +
                        "Captured sessions: ${originProfiles.size} | " +
                        "Identity-ready: $identityReadyProfiles | " +
                        "Candidate: $crossAccountCandidate | " +
                        "URL: ${tracked.url}"
            )

            if (ScannerConfig.crossAccountIdorEnabled) {
                testCrossAccountAccess(
                    api = api,
                    tracked = tracked,
                    requestTemplate = cleanOriginalRequest
                )
            }

            if (originalResponse.statusCode().toInt() !in 200..299) {
                if (baselineLeakDetected) {
                    addInfoDisclosureFinding(
                        api = api,
                        tracked = tracked,
                        request = cleanOriginalRequest,
                        statusCode =
                            originalResponse.statusCode().toInt(),
                        successfulVectors = emptyList()
                    )
                }

                api.logging().logToOutput(
                    "[INFO] Пропуск анализа ${tracked.url}: " +
                            "исходный статус ${originalResponse.statusCode()}"
                )

                return
            }

            // MIME-фильтр.
            val responseMimeType =
                originalResponse.headerValue("Content-Type")
                    ?.substringBefore(";")
                    ?.trim()
                    ?.lowercase()

            val isIgnoredMimeType =
                responseMimeType != null &&
                        ScannerConfig.ignoredMimeTypes.any { ignored ->
                            if (ignored.endsWith("/")) {
                                responseMimeType.startsWith(ignored)
                            } else {
                                responseMimeType == ignored
                            }
                        }

            if (isIgnoredMimeType) {
                if (baselineLeakDetected) {
                    addInfoDisclosureFinding(
                        api = api,
                        tracked = tracked,
                        request = cleanOriginalRequest,
                        statusCode =
                            originalResponse.statusCode().toInt(),
                        successfulVectors = emptyList()
                    )
                }

                api.logging().logToOutput(
                    "[INFO] Пропуск статического ресурса: " +
                            "${tracked.url} ($responseMimeType)"
                )

                return
            }

            val mutations =
                generateMutatedRequests(
                    cleanOriginalRequest,
                    tracked
                )

            val totalMutations =
                mutations.size

            if (totalMutations > 0) {
                dashboard.updateScanStatus(
                    scanId = scanId,
                    url = tracked.url,
                    totalMutations = totalMutations,
                    currentQueueSize = activeScanCount.get()
                )

                scanStatusStarted = true
            } else {
                api.logging().logToOutput(
                    "[INFO] IDOR-проверки пропущены для ${tracked.url}: " +
                            "нет доступных безопасных мутаций " +
                            "(HTTP-метод: ${tracked.method})."
                )
            }

            val vulnerableMutations =
                mutableListOf<Pair<String, IdorAnalysisResult>>()

            val infoLeakMutations =
                mutableListOf<Triple<String, HttpRequest, Int>>()

            var testedCount = 0

            for ((index, pair) in mutations.withIndex()) {
                val (mutationType, mutatedRequest) = pair

                testedCount++

                val mutatedResponse =
                    sendRequest(
                        api,
                        mutatedRequest
                    )

                val checkResult =
                    checkResponseForLeaks(
                        mutatedResponse.bodyToString(),
                        mutatedResponse.statusCode().toInt()
                    )

                if (checkResult == ResponseCheckResult.INFO_LEAK) {
                    infoLeakMutations.add(
                        Triple(
                            mutationType,
                            mutatedRequest,
                            mutatedResponse.statusCode().toInt()
                        )
                    )
                } else {
                    val extractedVictimId =
                        extractVictimIdFromMutation(
                            mutationType
                        )

                    val analysis =
                        analyzeIdorResponse(
                            originalMethod = tracked.method,
                            victimId = extractedVictimId,
                            baselineResponse = originalResponse,
                            mutatedResponse = mutatedResponse,
                            config = ScannerConfig
                        )

                    api.logging().logToOutput(
                        "[IDOR-CHECK] ${tracked.method} ${tracked.url} | " +
                                "Vector: $mutationType | " +
                                "HTTP: ${analysis.statusCode} | " +
                                "Verdict: ${analysis.verdict.severity} | " +
                                "Victim ID: ${analysis.containsVictimId} | " +
                                "Sensitive Data: ${analysis.containsSensitiveData} | " +
                                "Diff: ${"%.1f".format(analysis.similarityPercentage)}%"
                    )

                    if (ScannerConfig.verboseExport) {
                        auditLog.add(
                            AuditStep(
                                url = tracked.url,
                                method = tracked.method,
                                vectorType = mutationType,
                                mutatedRequestRaw = mutatedRequest.toString(),
                                responseStatusCode = analysis.statusCode,
                                responseBodySnippet =
                                    mutatedResponse.bodyToString().take(500),
                                verdictLabel = analysis.verdict.label,
                                responseDiffPercent =
                                    analysis.similarityPercentage,
                                victimIdReflected =
                                    analysis.containsVictimId,
                                sensitiveDataFound =
                                    analysis.containsSensitiveData
                            )
                        )
                    }

                    if (analysis.verdict.isVulnerable()) {
                        vulnerableMutations.add(
                            mutationType to analysis
                        )
                    }
                }

                dashboard.updateScanProgress(
                    scanId,
                    index + 1
                )
            }

            val lastInfoLeak =
                infoLeakMutations.lastOrNull()

            if (
                baselineLeakDetected ||
                lastInfoLeak != null
            ) {
                addInfoDisclosureFinding(
                    api = api,
                    tracked = tracked,
                    request =
                        lastInfoLeak?.second ?: cleanOriginalRequest,
                    statusCode =
                        lastInfoLeak?.third
                            ?: originalResponse.statusCode().toInt(),
                    successfulVectors =
                        infoLeakMutations.map { it.first }
                )
            }

            // Положительные IDOR-векторы.
            if (vulnerableMutations.isNotEmpty()) {
                val isKnownPublic =
                    ScannerConfig.publicEndpoints.any { endpoint ->
                        tracked.url.contains(
                            endpoint,
                            ignoreCase = true
                        )
                    }

                if (isKnownPublic) {
                    api.logging().logToOutput(
                        "[*] Игнорировано: публичный эндпоинт " +
                                "${tracked.url}"
                    )
                } else {
                    val severityRank = mapOf(
                        "Critical" to 4,
                        "High" to 3,
                        "Medium" to 2,
                        "Low" to 1,
                        "Info" to 0
                    )

                    val (_, bestAnalysis) =
                        vulnerableMutations.maxByOrNull {
                            severityRank[it.second.verdict.severity] ?: 0
                        } ?: vulnerableMutations.first()

                    api.logging().logToOutput(
                        "[!] НАЙДЕНА ПОТЕНЦИАЛЬНАЯ IDOR " +
                                "[${bestAnalysis.verdict.severity}]: ${tracked.url}"
                    )

                    api.logging().logToOutput(
                        "[!] Подозрительные векторы " +
                                "(${vulnerableMutations.size}): " +
                                vulnerableMutations.take(3)
                                    .joinToString(", ") { it.first } +
                                if (vulnerableMutations.size > 3) {
                                    " ... и ещё ${vulnerableMutations.size - 3}"
                                } else {
                                    ""
                                }
                    )

                    allVectorsByFinding[tracked.url] =
                        vulnerableMutations.map { it.first }

                    val finding = VulnerabilityFinding(
                        url = tracked.url,
                        type = "IDOR",
                        severity =
                            bestAnalysis.verdict.severity,
                        details = "",
                        request = cleanOriginalRequest,
                        successfulVectors =
                            vulnerableMutations.map { it.first }.take(3),
                        statusCode = bestAnalysis.statusCode,
                        responseDiff =
                            bestAnalysis.similarityPercentage,
                        victimIdReflected =
                            bestAnalysis.containsVictimId,
                        sensitiveDataFound =
                            bestAnalysis.containsSensitiveData
                    )

                    dashboard.addFinding(
                        finding.copy(
                            details = generateStructuredDetails(
                                finding,
                                vulnerableMutations,
                                totalTested = testedCount
                            )
                        )
                    )
                }
            }

            // Nuclei: только GET. Не повторяем операции записи.
            if (
                tracked.method == "GET" &&
                (
                        tracked.pathParams.isNotEmpty() ||
                                tracked.queryParams.isNotEmpty()
                        )
            ) {
                runNucleiScan(
                    api,
                    cleanOriginalRequest
                )
            }

        } catch (e: Exception) {
            api.logging().logToOutput(
                "[!] Ошибка при анализе ${tracked.url}: " +
                        (e.message ?: e.javaClass.simpleName)
            )
        } finally {
            if (scanStatusStarted) {
                dashboard.completeScanUrl(scanId)
            }
        }
    }

    // ================================================================
    // NUCLEI: ОТДЕЛЬНЫЙ ПОТОК И ОГРАНИЧЕННАЯ ОЧЕРЕДЬ
    // ================================================================

    private fun restrictTempFilePermissions(file: File) {
        runCatching {
            Files.setPosixFilePermissions(
                file.toPath(),
                PosixFilePermissions.fromString("rw-------")
            )
        }
    }

    private fun runNucleiScan(
        api: MontoyaApi,
        request: HttpRequest
    ) {
        if (!ScannerConfig.isNucleiAvailable) {
            return
        }

        val origin =
            requestOrigin(request.url())
                ?: return

        val normalizedPath =
            runCatching {
                java.net.URI(request.url()).path.orEmpty()
            }.getOrDefault("unknown")
                .replace(
                    Regex("""/\d+(?=/|$)"""),
                    "/{id}"
                )
                .let {
                    ScannerConfig.uuidRegex.replace(
                        it,
                        "{uuid}"
                    )
                }

        val scanKey =
            "$origin|$normalizedPath"

        if (!nucleiScanKeys.add(scanKey)) {
            return
        }

        try {
            nucleiExecutor.execute {
                val tempFiles =
                    mutableListOf<File>()

                var completedSuccessfully = false

                try {
                    val nucleiPath =
                        ScannerConfig.nucleiExecutablePath.ifBlank {
                            "/usr/bin/nuclei"
                        }

                    val outputFile =
                        File.createTempFile(
                            "autoscan_nuclei_",
                            ".jsonl"
                        ).also {
                            restrictTempFilePermissions(it)
                            tempFiles.add(it)
                        }

                    val errorFile =
                        File.createTempFile(
                            "autoscan_nuclei_",
                            ".err"
                        ).also {
                            restrictTempFilePermissions(it)
                            tempFiles.add(it)
                        }

                    val mapper = ObjectMapper()

                    val headers = buildList {
                        request.headerValue("Cookie")
                            ?.takeIf { it.isNotBlank() }
                            ?.let {
                                add("Cookie: $it")
                            }

                        request.headerValue("Authorization")
                            ?.takeIf { it.isNotBlank() }
                            ?.let {
                                add("Authorization: $it")
                            }
                    }

                    val configFile =
                        if (headers.isNotEmpty()) {
                            File.createTempFile(
                                "autoscan_nuclei_config_",
                                ".yaml"
                            ).also { file ->
                                restrictTempFilePermissions(file)
                                tempFiles.add(file)

                                file.writeText(
                                    "header:\n" +
                                            headers.joinToString("\n") { header ->
                                                "  - ${mapper.writeValueAsString(header)}"
                                            } +
                                            "\n"
                                )
                            }
                        } else {
                            null
                        }

                    val command = mutableListOf(
                        nucleiPath,
                        "-u",
                        request.url(),
                        "-jsonl",
                        "-silent",
                        "-duc",
                        "-no-interactsh",
                        "-timeout",
                        "30",
                        "-rl",
                        "5",
                        "-c",
                        "5"
                    )

                    if (configFile != null) {
                        command.add("-config")
                        command.add(configFile.absolutePath)
                    }

                    api.logging().logToOutput(
                        "[NUCLEI] Запуск: ${request.url()} | " +
                                "Executable: $nucleiPath"
                    )

                    val process = ProcessBuilder(command)
                        .redirectOutput(outputFile)
                        .redirectError(errorFile)
                        .start()

                    val finished = process.waitFor(
                        2,
                        TimeUnit.MINUTES
                    )

                    if (!finished) {
                        process.destroyForcibly()

                        api.logging().logToOutput(
                            "[NUCLEI] Превышено время выполнения: " +
                                    request.url()
                        )

                        return@execute
                    }

                    val exitCode =
                        process.exitValue()

                    if (exitCode != 0) {
                        val errorText =
                            errorFile.readText()
                                .trim()
                                .take(500)

                        api.logging().logToOutput(
                            "[NUCLEI] Ошибка выполнения. " +
                                    "Exit code: $exitCode. " +
                                    "Сообщение: ${
                                        errorText.ifBlank {
                                            "нет подробностей"
                                        }
                                    }"
                        )

                        return@execute
                    }

                    var findingsCount = 0

                    outputFile.forEachLine { line ->
                        if (line.isBlank()) {
                            return@forEachLine
                        }

                        try {
                            val jsonNode =
                                mapper.readTree(line)

                            val info =
                                jsonNode["info"]

                            val severity =
                                info?.get("severity")
                                    ?.asText()
                                    ?.uppercase()
                                    ?: "UNKNOWN"

                            if (
                                severity != "INFO" &&
                                severity != "UNKNOWN"
                            ) {
                                findingsCount++

                                val name =
                                    info?.get("name")
                                        ?.asText()
                                        ?: "Unknown"

                                api.logging().logToOutput(
                                    "[NUCLEI] НАЙДЕНО: [$severity] $name"
                                )

                                dashboard.addFinding(
                                    VulnerabilityFinding(
                                        url = jsonNode["matched-at"]
                                            ?.asText()
                                            ?: request.url(),
                                        type = "Nuclei",
                                        severity = severity,
                                        details = name,
                                        request = request,
                                        statusCode = jsonNode["status-code"]
                                            ?.asInt()
                                            ?: 0
                                    )
                                )
                            }
                        } catch (_: Exception) {
                            // Неподходящая строка JSONL.
                        }
                    }

                    completedSuccessfully = true

                    api.logging().logToOutput(
                        "[NUCLEI] Завершено: ${request.url()} | " +
                                "Найдено: $findingsCount | Exit code: 0"
                    )

                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()

                    api.logging().logToOutput(
                        "[NUCLEI] Выполнение прервано: ${e.message}"
                    )
                } catch (e: IOException) {
                    ScannerConfig.isNucleiAvailable = false
                    dashboard.updateNucleiStatus(false)

                    if (!nucleiUnavailableLogged) {
                        nucleiUnavailableLogged = true

                        api.logging().logToOutput(
                            "[NUCLEI] Ошибка запуска. Проверьте путь: " +
                                    ScannerConfig.nucleiExecutablePath
                        )
                    }
                } catch (e: Exception) {
                    api.logging().logToOutput(
                        "[NUCLEI] Ошибка: " +
                                (e.message ?: e.javaClass.simpleName)
                    )
                } finally {
                    tempFiles.forEach { file ->
                        runCatching {
                            file.delete()
                        }
                    }

                    if (!completedSuccessfully) {
                        nucleiScanKeys.remove(scanKey)
                    }
                }
            }
        } catch (_: RejectedExecutionException) {
            nucleiScanKeys.remove(scanKey)

            api.logging().logToOutput(
                "[NUCLEI] Очередь заполнена. Проверка пропущена: " +
                        request.url()
            )
        }
    }
}