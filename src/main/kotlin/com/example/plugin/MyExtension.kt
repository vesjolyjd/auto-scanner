package com.example.plugin

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.RedirectionMode
import burp.api.montoya.http.RequestOptions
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
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.scanner.audit.issues.AuditIssue
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity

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

    private val trackedRequestStoreLock = Any()

    private val trackedRequestKeysByIdentity =
        java.util.IdentityHashMap<TrackedRequest, String>()

    private val totalTrackedRequests =
        AtomicInteger(0)

    private val crossAccountQueueManager =
        CrossAccountQueueManager()

    private enum class CrossAccountCheckResult {
        COMPLETED,
        RETRYABLE,
        SKIPPED
    }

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

    private val nucleiRetryAfter =
        ConcurrentHashMap<String, Long>()

    private val publishedBurpIssueKeys =
        ConcurrentHashMap.newKeySet<String>()

    private val publishedNucleiIssueKeys =
        ConcurrentHashMap.newKeySet<String>()

    private fun publishNucleiPrometheusIssue(
        api: MontoyaApi,
        matchedAt: String,
        verification: PrometheusVerificationResult
    ) {
        if (!verification.confirmed) return

        val evidence = verification.evidence ?: run {
            api.logging().logToOutput(
                "[BURP-ISSUE] Prometheus подтверждён, " +
                        "но HTTP-доказательство отсутствует."
            )
            return
        }

        val issueName =
            "Prometheus Metrics Endpoint Exposed Without Authentication"

        val issueKey =
            "prometheus-metrics|" +
                    matchedAt.substringBefore("?")
                        .substringBefore("#")
                        .lowercase()

        if (!publishedNucleiIssueKeys.add(issueKey)) {
            return
        }

        try {
            val existingIssue =
                api.siteMap().issues().any { issue ->
                    issue.name() == issueName &&
                            issue.detail().contains(
                                "Endpoint: $matchedAt"
                            )
                }

            if (existingIssue) {
                api.logging().logToOutput(
                    "[BURP-ISSUE] Prometheus Issue уже существует: $matchedAt"
                )
                return
            }

            val detail = buildString {
                appendLine(
                    "Prometheus metrics endpoint is accessible without authentication."
                )
                appendLine()
                appendLine("Endpoint: $matchedAt")
                appendLine()
                appendLine(verification.details)
            }.trimEnd()

            val issue = AuditIssue.auditIssue(
                issueName,
                detail,
                """
                Restrict access to the Prometheus metrics endpoint.
                Expose metrics only to trusted monitoring systems.
                Require authentication or enforce network-level access controls.
            """.trimIndent(),
                matchedAt,
                AuditIssueSeverity.MEDIUM,
                AuditIssueConfidence.CERTAIN,
                """
                The endpoint was independently requested without Cookie,
                Authorization or Proxy-Authorization headers. The server
                returned a successful response containing Prometheus HELP
                and TYPE metadata.
            """.trimIndent(),
                """
                Configure the application or reverse proxy to restrict
                access to the metrics endpoint. Verify that unauthenticated
                external clients cannot retrieve operational metrics.
            """.trimIndent(),
                AuditIssueSeverity.MEDIUM,
                evidence
            )

            api.siteMap().add(issue)

            api.logging().logToOutput(
                "[BURP-ISSUE] Prometheus зарегистрирован: $matchedAt"
            )

        } catch (e: Exception) {
            publishedNucleiIssueKeys.remove(issueKey)

            api.logging().logToOutput(
                "[BURP-ISSUE] Ошибка регистрации Prometheus: " +
                        e.javaClass.simpleName
            )
        }
    }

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
        private const val MAX_TRACKED_REQUESTS = 500
        private const val MAX_AUTH_PROFILES_PER_ORIGIN = 2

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
            private fun rememberTrackedRequest(
                requestKey: String,
                tracked: TrackedRequest
            ): Boolean {
                return synchronized(trackedRequestStoreLock) {

                    if (!trackedRequestKeys.add(requestKey)) {
                        return@synchronized false
                    }

                    trackedRequests.add(tracked)

                    trackedRequestKeysByIdentity[tracked] = requestKey

                    totalTrackedRequests.incrementAndGet()

                    while (trackedRequests.size > MAX_TRACKED_REQUESTS) {
                        val removed = trackedRequests.removeAt(0)

                        val removedKey =
                            trackedRequestKeysByIdentity.remove(removed)

                        if (removedKey != null) {
                            trackedRequestKeys.remove(removedKey)
                        }

                        // Удаляем завершённое состояние только тогда,
                        // когда больше нет сохранённых запросов этого URL.
                        val crossAccountKey =
                            crossAccountRequestKey(removed)

                        val stillTracked = trackedRequests.any {
                            crossAccountRequestKey(it) == crossAccountKey
                        }

                        if (!stillTracked) {
                            crossAccountQueueManager.forgetCompletedState(
                                crossAccountKey
                            )
                        }
                    }

                    true
                }
            }

            override fun handleHttpRequestToBeSent(
                requestToBeSent: HttpRequestToBeSent
            ): RequestToBeSentAction {

                if (
                    requestToBeSent.toolSource()
                        .isFromTool(ToolType.PROXY)
                ) {

                    // Не обрабатываем трафик за пределами Burp Scope.
                    if (!requestToBeSent.isInScope()) {
                        return RequestToBeSentAction.continueWith(
                            requestToBeSent
                        )
                    }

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
                    val origin = requestOrigin(url)

                    val capturedProfile = if (hasAuthentication) {
                        captureAuthenticatedProfile(
                            requestToBeSent,
                            api
                        )
                    } else {
                        null
                    }

                    if (origin != null && capturedProfile != null) {
                        if (origin != null && capturedProfile != null) {
                            val profileState = crossAccountProfileState(origin)

                            if (
                                crossAccountQueueManager.shouldTriggerReplay(
                                    origin = origin,
                                    profileState = profileState
                                )
                            ) {
                                api.logging().logToOutput(
                                    "[SESSION-CAPTURE] Пара профилей готова. " +
                                            "Запускается проверка накопленных запросов: $origin"
                                )

                                scheduleCrossAccountReplay(api, origin)
                            }
                        }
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

                        val bodyFingerprint =
                            requestBodyFingerprint(tracked.originalRequest)

                        val requestKey =
                            "${tracked.method} ${tracked.url}#$sessionFingerprint#$bodyFingerprint"

                        if (rememberTrackedRequest(requestKey, tracked)) {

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
                        request.isInScope() &&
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
            var templateVersion = ""

            val available = try {
                // Проверяем исполняемый файл.
                val versionProcess = ProcessBuilder(
                    nucleiPath,
                    "-version"
                )
                    .redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .start()

                val versionFinished = versionProcess.waitFor(
                    5,
                    TimeUnit.SECONDS
                )

                if (!versionFinished) {
                    versionProcess.destroyForcibly()
                    versionProcess.waitFor(2, TimeUnit.SECONDS)

                    failureMessage =
                        "Таймаут проверки исполняемого файла"

                    false

                } else if (versionProcess.exitValue() != 0) {
                    failureMessage =
                        "Nuclei завершился с кодом ${versionProcess.exitValue()}"

                    false

                } else {
                    // Проверяем версию шаблонов без перечисления всей коллекции.
                    val templateOutput = File.createTempFile(
                        "autoscan_nuclei_version_",
                        ".txt"
                    )

                    try {
                        restrictTempFilePermissions(templateOutput)

                        val templateProcess = ProcessBuilder(
                            nucleiPath,
                            "-tv",
                            "-duc",
                            "-no-color"
                        )
                            .redirectErrorStream(true)
                            .redirectOutput(templateOutput)
                            .start()

                        val templateFinished = templateProcess.waitFor(
                            10,
                            TimeUnit.SECONDS
                        )

                        if (!templateFinished) {
                            templateProcess.destroy()

                            if (!templateProcess.waitFor(
                                    2,
                                    TimeUnit.SECONDS
                                )
                            ) {
                                templateProcess.destroyForcibly()
                                templateProcess.waitFor(
                                    2,
                                    TimeUnit.SECONDS
                                )
                            }

                            failureMessage =
                                "Таймаут проверки версии шаблонов"

                            false

                        } else if (templateProcess.exitValue() != 0) {
                            failureMessage =
                                "Ошибка проверки версии шаблонов: " +
                                        "exit code ${templateProcess.exitValue()}"

                            false

                        } else {
                            val output = templateOutput.readText()

                            val match = Regex(
                                """Public nuclei-templates version:\s*([^\s(]+)""",
                                RegexOption.IGNORE_CASE
                            ).find(output)

                            templateVersion =
                                match?.groupValues?.getOrNull(1).orEmpty()

                            val versionKnown =
                                templateVersion.isNotBlank() &&
                                        !templateVersion.equals(
                                            "unknown",
                                            ignoreCase = true
                                        ) &&
                                        !templateVersion.equals(
                                            "(unknown)",
                                            ignoreCase = true
                                        )

                            if (!versionKnown) {
                                failureMessage =
                                    "Версия nuclei-templates неизвестна. " +
                                            "Проверьте каталог шаблонов."

                                false
                            } else {
                                true
                            }
                        }
                    } finally {
                        runCatching {
                            templateOutput.delete()
                        }
                    }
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

            if (available) {
                api.logging().logToOutput(
                    "[NUCLEI] Исполняемый файл доступен: $nucleiPath"
                )

                api.logging().logToOutput(
                    "[NUCLEI] Версия шаблонов: $templateVersion"
                )
            } else {
                api.logging().logToOutput(
                    "[NUCLEI] Preflight не пройден: " +
                            (failureMessage ?: "неизвестная ошибка")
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
                            totalTrackedRequests.get()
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

        val materialParts = mutableListOf<String>()

        if (sessionCookies.isNotEmpty()) {
            materialParts.add(
                "cookie:${sessionCookies.joinToString(";")}"
            )
        }

        if (authorization.isNotBlank()) {
            materialParts.add(
                "authorization:${authorization.trim()}"
            )
        }

        if (materialParts.isEmpty()) {
            return null
        }

        val material = materialParts.joinToString("|")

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
                                        "profile",
                                        "data"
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
            var currentProfiles = ScannerConfig.testAuthProfiles

            var sameOriginProfiles =
                currentProfiles.filter { it.origin == origin }

// Оставляем только первые два профиля для этого origin.
            if (sameOriginProfiles.size > MAX_AUTH_PROFILES_PER_ORIGIN) {
                val retainedProfiles =
                    sameOriginProfiles.take(MAX_AUTH_PROFILES_PER_ORIGIN)

                val retainedIds =
                    retainedProfiles.map { it.id }.toSet()

                val removedCount =
                    sameOriginProfiles.size - retainedProfiles.size

                currentProfiles = currentProfiles.filter { profile ->
                    profile.origin != origin || profile.id in retainedIds
                }

                ScannerConfig.testAuthProfiles = currentProfiles
                sameOriginProfiles = retainedProfiles

                api.logging().logToOutput(
                    "[SESSION-CAPTURE] Удалено лишних профилей: $removedCount | " +
                            "Оставлено: $MAX_AUTH_PROFILES_PER_ORIGIN | Origin: $origin"
                )
            }

            // Тот же пользователь с обновившимся JWT.
            // Сопоставляем профили по набору идентификаторов,
// а не по случайному совпадению одного значения.
            val incomingMarkers = jwtMarkers
                .map { it.trim().lowercase() }
                .filter { it.isNotBlank() }
                .toSet()

            val identityMatch =
                currentProfiles.firstOrNull { profile ->

                    if (
                        profile.origin != origin ||
                        incomingMarkers.isEmpty()
                    ) {
                        false
                    } else {
                        val existingMarkers =
                            profile.identityMarkers
                                .map { it.trim().lowercase() }
                                .filter { it.isNotBlank() }
                                .toSet()

                        val commonMarkers =
                            existingMarkers.intersect(incomingMarkers)

                        existingMarkers.isNotEmpty() &&
                                (
                                        existingMarkers == incomingMarkers ||
                                                (
                                                        commonMarkers.size >= 2 &&
                                                                (
                                                                        existingMarkers.containsAll(
                                                                            incomingMarkers
                                                                        ) ||
                                                                                incomingMarkers.containsAll(
                                                                                    existingMarkers
                                                                                )
                                                                        )
                                                        )
                                        )
                    }
                }

            if (identityMatch != null) {
                val mergedCookie = cookie.ifBlank {
                    identityMatch.cookie
                }
                val mergedAuthorization = authorization.ifBlank {
                    identityMatch.authorization
                }

                val updatedFingerprint = calculateSessionFingerprint(
                    origin,
                    mergedCookie,
                    mergedAuthorization
                ) ?: fingerprint

                val updatedMarkers = (identityMatch.identityMarkers + jwtMarkers)
                    .filter { it.isNotBlank() }
                    .distinctBy { it.trim().lowercase() }
                    .toSet()

                val updated = identityMatch.copy(
                    cookie = mergedCookie,
                    authorization = mergedAuthorization,
                    sessionFingerprint = updatedFingerprint,
                    identityMarkers = updatedMarkers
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
                val mergedCookie = cookie.ifBlank {
                    fingerprintMatch.cookie
                }
                val mergedAuthorization = authorization.ifBlank {
                    fingerprintMatch.authorization
                }

                val updatedFingerprint = calculateSessionFingerprint(
                    origin,
                    mergedCookie,
                    mergedAuthorization
                ) ?: fingerprint

                val updatedMarkers = (fingerprintMatch.identityMarkers + jwtMarkers)
                    .filter { it.isNotBlank() }
                    .distinctBy { it.trim().lowercase() }
                    .toSet()

                val updated = fingerprintMatch.copy(
                    cookie = mergedCookie,
                    authorization = mergedAuthorization,
                    sessionFingerprint = updatedFingerprint,
                    identityMarkers = updatedMarkers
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

            // На одном origin используем не более двух профилей.
            if (sameOriginProfiles.size >= MAX_AUTH_PROFILES_PER_ORIGIN) {
                if (profileCaptureLimitLogged.add(origin)) {
                    api.logging().logToOutput(
                        "[SESSION-CAPTURE] Достигнут лимит двух аккаунтов. " +
                                "Новая сессия не добавлена: $origin"
                    )
                }

                return null
            }

            val label = when (sameOriginProfiles.size) {
                0 -> "A"
                1 -> "B"
                else -> return null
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
    ): HttpResponse {

        // Повторная проверка непосредственно перед отправкой.
        check(request.isInScope()) {
            "Отправка отменена: URL вне Burp Scope"
        }

        return api.http()
            .sendRequest(
                request,
                RequestOptions.requestOptions()
                    .withRedirectionMode(
                        RedirectionMode.IN_SCOPE
                    )
            )
            .response()
    }

    private data class PrometheusVerificationResult(
        val confirmed: Boolean,
        val details: String,
        val evidence: HttpRequestResponse? = null
    )

    private fun verifyUnauthenticatedPrometheusMetrics(
        api: MontoyaApi,
        sourceRequest: HttpRequest,
        matchedAt: String
    ): PrometheusVerificationResult {

        val sourceOrigin =
            requestOrigin(sourceRequest.url())

        val targetOrigin =
            requestOrigin(matchedAt)

        if (
            sourceOrigin == null ||
            targetOrigin == null ||
            sourceOrigin != targetOrigin
        ) {
            return PrometheusVerificationResult(
                confirmed = false,
                details = "Unauthenticated verification: skipped (origin mismatch)"
            )
        }

        return try {
            // Создаём новый GET без переноса сессионных заголовков.
            val probeRequest =
                HttpRequest.httpRequestFromUrl(matchedAt)
                    .withHeader("Cache-Control", "no-cache")
                    .withHeader("Pragma", "no-cache")

            if (!probeRequest.isInScope()) {
                return PrometheusVerificationResult(
                    confirmed = false,
                    details = "Unauthenticated verification: skipped (outside Burp Scope)"
                )
            }

            val authenticationHeaders =
                probeRequest.headers().filter { header ->
                    header.name().equals("Cookie", ignoreCase = true) ||
                            header.name().equals(
                                "Authorization",
                                ignoreCase = true
                            ) ||
                            header.name().equals(
                                "Proxy-Authorization",
                                ignoreCase = true
                            )
                }

            if (authenticationHeaders.isNotEmpty()) {
                return PrometheusVerificationResult(
                    confirmed = false,
                    details = "Unauthenticated verification: aborted (auth header present)"
                )

            }

            val response = sendRequest(
                api,
                probeRequest
            )

            val statusCode =
                response.statusCode().toInt()

            val contentType =
                response.headerValue("Content-Type")
                    ?.substringBefore(";")
                    ?.trim()
                    ?: "unknown"

            val body =
                response.bodyToString()

            val lines =
                body.lineSequence()
                    .map { it.trim() }
                    .toList()

            val hasHelpMetadata =
                lines.any {
                    it.startsWith("# HELP ")
                }

            val hasTypeMetadata =
                lines.any {
                    it.startsWith("# TYPE ")
                }

            val prometheusFormatDetected =
                hasHelpMetadata && hasTypeMetadata

            val confirmed =
                statusCode in 200..299 &&
                        prometheusFormatDetected

            val metricFamilies =
                lines
                    .filter { it.startsWith("# HELP ") }
                    .map {
                        it.removePrefix("# HELP ")
                            .substringBefore(" ")
                    }
                    .distinct()
                    .take(10)

            val details = buildString {
                appendLine(
                    "Unauthenticated verification: " +
                            if (confirmed) "CONFIRMED" else "NOT CONFIRMED"
                )

                appendLine("Probe: GET $matchedAt")
                appendLine("HTTP status: $statusCode")
                appendLine("Content-Type: $contentType")
                appendLine("Authentication headers: absent")

                appendLine(
                    "Prometheus format: " +
                            if (prometheusFormatDetected) {
                                "detected"
                            } else {
                                "not detected"
                            }
                )

                if (metricFamilies.isNotEmpty()) {
                    appendLine()
                    appendLine("Exposed metric families:")

                    metricFamilies.forEach {
                        appendLine("- $it")
                    }
                }

                appendLine()

                if (confirmed) {
                    appendLine(
                        "The endpoint returned Prometheus metrics " +
                                "without authentication."
                    )

                    appendLine(
                        "Impact: disclosure of application runtime, " +
                                "infrastructure and aggregated business metrics."
                    )

                    appendLine(
                        "Recommendation: restrict access to trusted " +
                                "monitoring systems or require authentication."
                    )
                } else {
                    appendLine(
                        "The Nuclei match was not independently " +
                                "confirmed without authentication."
                    )
                }
            }.trimEnd()

            val safeResponse =
                if (
                    response.headers().any {
                        it.name().equals("Set-Cookie", ignoreCase = true)
                    }
                ) {
                    response
                        .withRemovedHeader("Set-Cookie")
                        .withAddedHeader("Set-Cookie", "[REDACTED]")
                } else {
                    response
                }

            val evidence =
                HttpRequestResponse.httpRequestResponse(
                    probeRequest,
                    safeResponse
                )

            PrometheusVerificationResult(
                confirmed = confirmed,
                details = details,
                evidence = evidence.takeIf { confirmed }
            )

        } catch (e: Exception) {
            PrometheusVerificationResult(
                confirmed = false,
                details = "Unauthenticated verification failed: " +
                        e.javaClass.simpleName
            )
        }
    }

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
            response = response,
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

    private fun publishCrossAccountIssue(
        api: MontoyaApi,
        tracked: TrackedRequest,
        owner: ProfileResourceSnapshot,
        accessor: ProfileResourceSnapshot,
        confirmedPath: String
    ) {
        val issueName =
            "Insecure Direct Object Reference (IDOR) - Cross-account access"

        val issueKey = listOf(
            tracked.method.uppercase(),
            tracked.url.substringBefore("#"),
            owner.profileId,
            accessor.profileId
        ).joinToString("|")

        if (!publishedBurpIssueKeys.add(issueKey)) {
            return
        }

        try {
            val existingIssue = api.siteMap().issues().any { issue ->
                issue.name() == issueName &&
                        issue.baseUrl().equals(
                            tracked.url,
                            ignoreCase = true
                        ) &&
                        issue.detail().contains(
                            "Resource owner profile: ${owner.profileName}"
                        ) &&
                        issue.detail().contains(
                            "Accessing profile: ${accessor.profileName}"
                        )
            }

            if (existingIssue) {
                api.logging().logToOutput(
                    "[BURP-ISSUE] Уже зарегистрировано: ${tracked.url}"
                )
                return
            }

            fun redactRequest(source: HttpRequest): HttpRequest {
                var result = source

                val sensitiveHeaders = listOf(
                    "Cookie",
                    "Authorization",
                    "Proxy-Authorization"
                )

                for (headerName in sensitiveHeaders) {
                    val exists = result.headers().any {
                        it.name().equals(
                            headerName,
                            ignoreCase = true
                        )
                    }

                    if (exists) {
                        result = result
                            .withRemovedHeader(headerName)
                            .withHeader(headerName, "[REDACTED]")
                    }
                }

                return result
            }

            fun redactResponse(source: HttpResponse): HttpResponse {
                val hasSetCookie = source.headers().any {
                    it.name().equals(
                        "Set-Cookie",
                        ignoreCase = true
                    )
                }

                return if (hasSetCookie) {
                    source
                        .withRemovedHeader("Set-Cookie")
                        .withAddedHeader("Set-Cookie", "[REDACTED]")
                } else {
                    source
                }
            }

            val evidence = listOf(
                HttpRequestResponse.httpRequestResponse(
                    redactRequest(owner.request),
                    redactResponse(owner.response)
                ),
                HttpRequestResponse.httpRequestResponse(
                    redactRequest(accessor.request),
                    redactResponse(accessor.response)
                )
            )

            val detail = buildString {
                appendLine("Confirmed cross-account IDOR.")
                appendLine()
                appendLine("URL: ${tracked.url}")
                appendLine("Method: ${tracked.method}")
                appendLine("Resource owner profile: ${owner.profileName}")
                appendLine("Accessing profile: ${accessor.profileName}")
                appendLine("HTTP status: ${accessor.statusCode}")
                appendLine("Ownership field: $confirmedPath")
                appendLine()
                appendLine(
                    "The accessing profile received the ownership marker " +
                            "observed in the resource owner's response."
                )
                appendLine()
                appendLine(
                    "Evidence contains both the owner's response and " +
                            "the cross-account response."
                )
                appendLine(
                    "Authentication headers and Set-Cookie values " +
                            "were redacted in the stored evidence."
                )
            }.trimEnd()

            val issue = AuditIssue.auditIssue(
                issueName,
                detail,
                """
                Enforce server-side authorization for every resource access.
                Verify that the authenticated principal owns the requested
                object or has an explicitly granted permission to access it.
                Do not rely solely on client-supplied resource identifiers.
            """.trimIndent(),
                tracked.url,
                AuditIssueSeverity.HIGH,
                AuditIssueConfidence.CERTAIN,
                """
                A user authenticated as one profile received a resource
                ownership marker belonging to another authenticated profile.
                Both profile responses and resource identifiers were compared.
            """.trimIndent(),
                """
                Implement object-level authorization on the server for every
                read and write operation. Add regression tests that verify
                cross-account access is rejected.
            """.trimIndent(),
                AuditIssueSeverity.HIGH,
                evidence
            )

            api.siteMap().add(issue)

            api.logging().logToOutput(
                "[BURP-ISSUE] Зарегистрировано: " +
                        "[$issueName] ${tracked.url}"
            )

        } catch (e: Exception) {
            publishedBurpIssueKeys.remove(issueKey)

            api.logging().logToOutput(
                "[BURP-ISSUE] Ошибка регистрации: " +
                        "${e.javaClass.simpleName}"
            )
        }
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
            appendLine("Method: ${tracked.method}")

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

            appendLine("Sensitive data match: $sharedSensitiveData")
        }.trimEnd()

        dashboard.addFinding(
            VulnerabilityFinding(
                url = tracked.url,
                type = findingType,
                severity = severity,
                details = details,
                request = accessor.request,
                response = accessor.response,
                successfulVectors = listOf(vector),
                statusCode = accessor.statusCode,
                responseDiff = null,
                victimIdReflected = false,
                sensitiveDataFound = sharedSensitiveData
            )
        )

        if (confirmedPath != null) {
            publishCrossAccountIssue(
                api = api,
                tracked = tracked,
                owner = owner,
                accessor = accessor,
                confirmedPath = confirmedPath
            )
        }

        api.logging().logToOutput(
            "[IDOR-CROSS-ACCOUNT] $findingType | " +
                    "Owner: ${owner.profileName} | " +
                    "Accessor: ${accessor.profileName} | " +
                    "URL: ${tracked.url}"
        )
    }

    private fun requestBodyFingerprint(
        request: HttpRequest
    ): String {
        val body = request.bodyToString()

        if (body.isEmpty()) {
            return "empty"
        }

        return MessageDigest.getInstance("SHA-256")
            .digest(body.toByteArray(Charsets.UTF_8))
            .joinToString("") {
                "%02x".format(it.toInt() and 0xff)
            }
    }

    private fun crossAccountRequestKey(
        tracked: TrackedRequest
    ): String {
        val bodyFingerprint =
            requestBodyFingerprint(tracked.originalRequest)

        return "${tracked.method.uppercase()} " +
                "${tracked.url.substringBefore("#")}#body=$bodyFingerprint"
    }

    private fun crossAccountProfileState(
        origin: String
    ): String? {
        val profiles = synchronized(profileCaptureLock) {
            ScannerConfig.testAuthProfiles
                .filter {
                    it.origin == origin && it.isConfigured
                }
                .take(MAX_AUTH_PROFILES_PER_ORIGIN)
        }

        if (profiles.size < 2) {
            return null
        }

        val state = profiles
            .sortedBy { it.id }
            .joinToString("||") { profile ->
                val markers = profile.identityMarkers
                    .map { it.trim().lowercase() }
                    .filter { it.isNotBlank() }
                    .sorted()

                "${profile.id}:${profile.sessionFingerprint}:" +
                        markers.joinToString(",")
            }

        return MessageDigest.getInstance("SHA-256")
            .digest(state.toByteArray(Charsets.UTF_8))
            .joinToString("") {
                "%02x".format(it.toInt() and 0xff)
            }
    }

    private fun runCrossAccountCheck(
        api: MontoyaApi,
        tracked: TrackedRequest,
        requestTemplate: HttpRequest
    ) {
        if (
            !ScannerConfig.crossAccountIdorEnabled ||
            !isCrossAccountCandidate(tracked)
        ) {
            return
        }

        val origin = requestOrigin(tracked.url)

        val profileState = origin?.let {
            crossAccountProfileState(it)
        }

        val requestKey = crossAccountRequestKey(tracked)

        if (
            !crossAccountQueueManager.tryStartCheck(
                requestKey = requestKey,
                profileState = profileState
            )
        ) {
            return
        }

        var completedProfileState: String? = null

        try {
            when (
                testCrossAccountAccess(
                    api = api,
                    tracked = tracked,
                    requestTemplate = requestTemplate
                )
            ) {
                CrossAccountCheckResult.COMPLETED -> {
                    val currentState = origin?.let {
                        crossAccountProfileState(it)
                    }

                    if (
                        profileState != null &&
                        currentState == profileState
                    ) {
                        completedProfileState = profileState
                    }
                }

                CrossAccountCheckResult.RETRYABLE -> {
                    api.logging().logToOutput(
                        "[IDOR-CROSS-ACCOUNT] Проверка не завершена. " +
                                "Повтор разрешён при следующем запросе: " +
                                tracked.url
                    )
                }

                CrossAccountCheckResult.SKIPPED -> Unit
            }
        } catch (e: Exception) {
            api.logging().logToOutput(
                "[IDOR-CROSS-ACCOUNT] Ошибка проверки: " +
                        "${tracked.url} | ${e.javaClass.simpleName}"
            )
        } finally {
            crossAccountQueueManager.finishCheck(
                requestKey = requestKey,
                completedProfileState = completedProfileState
            )
        }
    }

    private fun scheduleCrossAccountReplay(
        api: MontoyaApi,
        origin: String
    ) {
        val candidates = synchronized(trackedRequestStoreLock) {
            trackedRequests
                .filter { request ->
                    requestOrigin(request.url) == origin &&
                            isCrossAccountCandidate(request)
                }
                .distinctBy { request ->
                    crossAccountRequestKey(request)
                }
        }

        for (tracked in candidates) {
            val replayKey = crossAccountRequestKey(tracked)

            if (!crossAccountQueueManager.tryQueueReplay(replayKey)) {
                continue
            }

            val sessionKey =
                "cross-account-replay:$replayKey:${System.nanoTime()}"

            val latch = CountDownLatch(1)
            activeSessions[sessionKey] = latch

            val activeCount = activeScanCount.incrementAndGet()
            dashboard.updateQueueSize(activeCount)

            try {
                idorExecutor.execute {
                    try {
                        if (!tracked.originalRequest.isInScope()) {
                            return@execute
                        }

                        val cleanRequest =
                            tracked.originalRequest
                                .withRemovedHeader("If-None-Match")
                                .withRemovedHeader("If-Modified-Since")
                                .withUpdatedHeader("Cache-Control", "no-cache")

                        api.logging().logToOutput(
                            "[IDOR-CROSS-ACCOUNT] Повторная проверка " +
                                    "после захвата второго профиля: ${tracked.url}"
                        )

                        runCrossAccountCheck(
                            api = api,
                            tracked = tracked,
                            requestTemplate = cleanRequest
                        )
                    } catch (e: Exception) {
                        api.logging().logToOutput(
                            "[IDOR-CROSS-ACCOUNT] Ошибка повторной проверки: " +
                                    "${tracked.url} | ${e.javaClass.simpleName}"
                        )
                    } finally {
                        crossAccountQueueManager.finishReplayQueue(replayKey)

                        activeSessions.remove(sessionKey)

                        val remaining =
                            activeScanCount.decrementAndGet().coerceAtLeast(0)

                        dashboard.updateQueueSize(remaining)
                        latch.countDown()
                    }
                }
            } catch (e: RejectedExecutionException) {
                crossAccountQueueManager.finishReplayQueue(replayKey)
                activeSessions.remove(sessionKey)

                val remaining =
                    activeScanCount.decrementAndGet().coerceAtLeast(0)

                dashboard.updateQueueSize(remaining)
                latch.countDown()

                api.logging().logToOutput(
                    "[IDOR-CROSS-ACCOUNT] Очередь заполнена: ${tracked.url}"
                )
            }
        }
    }

    private fun testCrossAccountAccess(
        api: MontoyaApi,
        tracked: TrackedRequest,
        requestTemplate: HttpRequest
    ): CrossAccountCheckResult {
        if (!ScannerConfig.crossAccountIdorEnabled) {
            return CrossAccountCheckResult.SKIPPED
        }

        if (!requestTemplate.isInScope()) {
            api.logging().logToOutput(
                "[SCOPE] Cross-Account проверка пропущена: " +
                        "URL вне Burp Scope: ${tracked.url}"
            )
            return CrossAccountCheckResult.SKIPPED
        }

        if (!isCrossAccountCandidate(tracked)) {
            return CrossAccountCheckResult.SKIPPED
        }

        val targetOrigin =
            requestOrigin(tracked.url)
                ?: return CrossAccountCheckResult.SKIPPED

        val profiles =
            synchronized(profileCaptureLock) {
                val current =
                    ScannerConfig.testAuthProfiles

                val originProfiles =
                    current.filter {
                        it.origin == targetOrigin
                    }

                val retained =
                    originProfiles.take(MAX_AUTH_PROFILES_PER_ORIGIN)

                if (originProfiles.size > retained.size) {
                    val retainedIds =
                        retained.map { it.id }.toSet()

                    ScannerConfig.testAuthProfiles =
                        current.filter {
                            it.origin != targetOrigin ||
                                    it.id in retainedIds
                        }

                    api.logging().logToOutput(
                        "[SESSION-CAPTURE] Удалены лишние профили перед Cross-Account: " +
                                "${originProfiles.size - retained.size}"
                    )
                }

                retained.filter { it.isConfigured }
            }

        if (profiles.size < 2) {
            api.logging().logToOutput(
                "[IDOR-CROSS-ACCOUNT] Проверка пропущена: " +
                        "недостаточно настроенных профилей."
            )
            return CrossAccountCheckResult.SKIPPED
        }

        val snapshots =
            mutableListOf<ProfileResourceSnapshot>()

        var retryableFailure = false

        for (profile in profiles) {
            try {
                val profileRequest = applyProfileCredentials(
                    requestTemplate,
                    profile
                )

                if (!profileRequest.isInScope()) {
                    api.logging().logToOutput(
                        "[SCOPE] Запрос профиля пропущен: " +
                                "${profile.displayName} | ${tracked.url}"
                    )
                    continue
                }

                // Проверяем, что в запросе присутствуют только
                // учётные данные выбранного профиля.
                val actualCookieHeaders = profileRequest.headers()
                    .filter {
                        it.name().equals("Cookie", ignoreCase = true)
                    }
                    .map { it.value() }

                val actualAuthorizationHeaders = profileRequest.headers()
                    .filter {
                        it.name().equals("Authorization", ignoreCase = true)
                    }
                    .map { it.value() }

                val expectedCookieHeaders =
                    if (profile.cookie.isBlank()) {
                        emptyList()
                    } else {
                        listOf(profile.cookie)
                    }

                val expectedAuthorizationHeaders =
                    if (profile.authorization.isBlank()) {
                        emptyList()
                    } else {
                        listOf(profile.authorization)
                    }

                val cookieMatches =
                    actualCookieHeaders == expectedCookieHeaders

                val authorizationMatches =
                    actualAuthorizationHeaders == expectedAuthorizationHeaders

                // Не отправляем запрос, если заголовки не совпали.
                if (!cookieMatches || !authorizationMatches) {
                    retryableFailure = true

                    api.logging().logToOutput(
                        "[CROSS-AUTH-DIAG] Профиль " +
                                "${profile.displayName} пропущен: " +
                                "Cookie exact match=$cookieMatches | " +
                                "Authorization exact match=$authorizationMatches"
                    )
                    continue
                }

                // Отправляем запрос с проверенными заголовками.
                val response = sendRequest(
                    api,
                    profileRequest
                )

                val body = response.bodyToString()

                val responseContentType =
                    response.headerValue("Content-Type")
                        .substringBefore(";")
                        .trim()

                // Не записываем содержимое ответа и значения токенов в лог.
                api.logging().logToOutput(
                    "[CROSS-AUTH-DIAG] " +
                            "Profile: ${profile.displayName} | " +
                            "Authorization configured: " +
                            "${profile.authorization.isNotBlank()} | " +
                            "Cookie configured: ${profile.cookie.isNotBlank()} | " +
                            "Credentials exact match: true | " +
                            "HTTP: ${response.statusCode()} | " +
                            "Content-Type: $responseContentType | " +
                            "Response bytes: " +
                            "${body.toByteArray(Charsets.UTF_8).size}"
                )

                // Не используем ответ 401 для снимка,
                // но сохраняем профиль для следующих запросов.
                val responseStatus = response.statusCode().toInt()

                if (
                    responseStatus == 401 ||
                    responseStatus == 408 ||
                    responseStatus == 425 ||
                    responseStatus == 429 ||
                    responseStatus in 500..599
                ) {
                    retryableFailure = true

                    api.logging().logToOutput(
                        "[IDOR-CROSS-ACCOUNT] Временный ответ профиля: " +
                                "${profile.displayName} | HTTP $responseStatus. " +
                                "Повтор разрешён."
                    )
                    continue
                }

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
                retryableFailure = true

                api.logging().logToOutput(
                    "[IDOR-CROSS-ACCOUNT] Ошибка запроса профиля " +
                            "${profile.displayName}: " +
                            e.javaClass.simpleName
                )
            }
        }



        if (snapshots.size < 2) {
            return if (retryableFailure) {
                CrossAccountCheckResult.RETRYABLE
            } else {
                CrossAccountCheckResult.COMPLETED
            }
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

        val successfulSnapshots =
            snapshots.filter {
                it.statusCode in 200..299
            }

        if (successfulSnapshots.size < 2) {
            return if (retryableFailure) {
                CrossAccountCheckResult.RETRYABLE
            } else {
                CrossAccountCheckResult.COMPLETED
            }
        }

        // Для определения владельцев используем только профили,
        // которые успешно получили JSON-ответ от ресурса.
        val successfulProfileIds =
            successfulSnapshots
                .map { it.profileId }
                .toSet()

        val analyzerProfiles =
            profiles.map { profile ->
                CrossAccountIdorAnalyzer.ProfileIdentity(
                    profileId = profile.id,
                    identityMarkers = profile.identityMarkers
                )
            }

        val analyzerSnapshots =
            successfulSnapshots.map { snapshot ->
                CrossAccountIdorAnalyzer.SnapshotEvidence(
                    profileId = snapshot.profileId,
                    ownershipFields = snapshot.ownershipFields,
                    resourceIdentifiers = snapshot.resourceIdentifiers,
                    sensitiveFields = snapshot.sensitiveFields
                )
            }

        val decisions = CrossAccountIdorAnalyzer.analyze(
            profiles = analyzerProfiles,
            successfulProfileIds = successfulProfileIds,
            snapshots = analyzerSnapshots
        )

        for (decision in decisions) {

            val ownerSnapshot =
                successfulSnapshots[decision.ownerSnapshotIndex]

            val accessorSnapshot =
                successfulSnapshots[decision.accessorSnapshotIndex]

            addCrossAccountFinding(
                api = api,
                tracked = tracked,
                owner = ownerSnapshot,
                accessor = accessorSnapshot,
                confirmedPath = decision.confirmedPath,
                sharedSensitiveData = decision.sharedSensitiveData
            )
        }

        return CrossAccountCheckResult.COMPLETED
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

            // Scope мог измениться, пока запрос ожидал в очереди.
            if (!tracked.originalRequest.isInScope()) {
                api.logging().logToOutput(
                    "[SCOPE] IDOR-проверка отменена: " +
                            "URL больше не входит в Burp Scope: " +
                            tracked.url
                )
                return
            }

            var cleanOriginalRequest =
                tracked.originalRequest
                    .withRemovedHeader("If-None-Match")
                    .withRemovedHeader("If-Modified-Since")
                    .withUpdatedHeader("Cache-Control", "no-cache")

            var originalResponse = sendRequest(
                api,
                cleanOriginalRequest
            )

            var baselineLeakDetected =
                checkResponseForLeaks(
                    originalResponse.bodyToString(),
                    originalResponse.statusCode().toInt()
                ) == ResponseCheckResult.INFO_LEAK

            val targetOrigin = requestOrigin(tracked.url)

            val originProfiles =
                if (targetOrigin != null) {
                    ScannerConfig.testAuthProfiles
                        .toList()
                        .filter { profile ->
                            profile.origin == targetOrigin &&
                                    profile.isConfigured
                        }
                } else {
                    emptyList()
                }

            // При 401/403 пытаемся восстановить baseline
            // только с профилем, однозначно соответствующим
            // исходным JWT-маркерам запроса.
            if (
                originalResponse.statusCode().toInt() in setOf(401, 403)
            ) {
                val requestMarkers =
                    extractJwtIdentityMarkers(cleanOriginalRequest)
                        .map { it.trim().lowercase() }
                        .filter { it.isNotBlank() }
                        .toSet()

                val matchingProfiles =
                    if (requestMarkers.isEmpty()) {
                        emptyList()
                    } else {
                        originProfiles.filter { profile ->
                            val profileMarkers =
                                profile.identityMarkers
                                    .map { it.trim().lowercase() }
                                    .filter { it.isNotBlank() }
                                    .toSet()

                            val commonMarkers =
                                profileMarkers.intersect(requestMarkers)

                            profileMarkers.isNotEmpty() &&
                                    (
                                            profileMarkers == requestMarkers ||
                                                    (
                                                            commonMarkers.size >= 2 &&
                                                                    (
                                                                            profileMarkers.containsAll(
                                                                                requestMarkers
                                                                            ) ||
                                                                                    requestMarkers.containsAll(
                                                                                        profileMarkers
                                                                                    )
                                                                            )
                                                            )
                                            )
                        }
                    }

                if (matchingProfiles.size == 1) {
                    val matchedProfile = matchingProfiles.single()

                    val retryRequest = applyProfileCredentials(
                        cleanOriginalRequest,
                        matchedProfile
                    )

                    val actualCookieHeaders = retryRequest.headers()
                        .filter {
                            it.name().equals("Cookie", ignoreCase = true)
                        }
                        .map { it.value() }

                    val actualAuthorizationHeaders = retryRequest.headers()
                        .filter {
                            it.name().equals(
                                "Authorization",
                                ignoreCase = true
                            )
                        }
                        .map { it.value() }

                    val expectedCookieHeaders =
                        if (matchedProfile.cookie.isBlank()) {
                            emptyList()
                        } else {
                            listOf(matchedProfile.cookie)
                        }

                    val expectedAuthorizationHeaders =
                        if (matchedProfile.authorization.isBlank()) {
                            emptyList()
                        } else {
                            listOf(matchedProfile.authorization)
                        }

                    val credentialsMatch =
                        actualCookieHeaders == expectedCookieHeaders &&
                                actualAuthorizationHeaders ==
                                expectedAuthorizationHeaders

                    if (
                        retryRequest.isInScope() &&
                        credentialsMatch
                    ) {
                        val retryResponse = sendRequest(
                            api,
                            retryRequest
                        )

                        val retryStatus =
                            retryResponse.statusCode().toInt()

                        api.logging().logToOutput(
                            "[BASELINE-REAUTH] Profile: " +
                                    "${matchedProfile.displayName} | " +
                                    "Credentials exact match: true | " +
                                    "HTTP: $retryStatus"
                        )

                        if (retryStatus in 200..299) {
                            cleanOriginalRequest = retryRequest
                            originalResponse = retryResponse

                            baselineLeakDetected =
                                baselineLeakDetected ||
                                        checkResponseForLeaks(
                                            retryResponse.bodyToString(),
                                            retryStatus
                                        ) == ResponseCheckResult.INFO_LEAK

                            api.logging().logToOutput(
                                "[BASELINE-REAUTH] Baseline восстановлен. " +
                                        "Обычный IDOR-анализ продолжится."
                            )
                        }
                    } else {
                        api.logging().logToOutput(
                            "[BASELINE-REAUTH] Повтор пропущен: " +
                                    "Scope или проверка credentials не пройдены."
                        )
                    }
                } else {
                    api.logging().logToOutput(
                        "[BASELINE-REAUTH] Повтор пропущен: " +
                                "исходный JWT не сопоставился " +
                                "ровно с одним профилем."
                    )
                }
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
                runCrossAccountCheck(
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

            val generatedMutations =
                generateMutatedRequests(
                    cleanOriginalRequest,
                    tracked
                )

            // Оставляем только те мутации, которые входят в Burp Scope.
            val mutations =
                generatedMutations.filter { (_, mutatedRequest) ->
                    mutatedRequest.isInScope()
                }

            val skippedOutOfScope =
                generatedMutations.size - mutations.size

            if (skippedOutOfScope > 0) {
                api.logging().logToOutput(
                    "[SCOPE] Пропущено мутаций вне Scope: " +
                            skippedOutOfScope +
                            " | URL: ${tracked.url}"
                )
            }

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

                // Повторная проверка непосредственно перед отправкой.
                if (!mutatedRequest.isInScope()) {
                    api.logging().logToOutput(
                        "[SCOPE] Мутация пропущена: " +
                                "$mutationType | ${mutatedRequest.url()}"
                    )

                    dashboard.updateScanProgress(
                        scanId,
                        index + 1
                    )
                    continue
                }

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
        if (!request.isInScope()) {
            api.logging().logToOutput(
                "[SCOPE] Nuclei пропущен: URL вне Burp Scope"
            )
            return
        }

        if (!ScannerConfig.isNucleiAvailable) {
            return
        }

        val origin =
            requestOrigin(request.url())
                ?: return

        // Nuclei выполняет host-level проверку один раз на origin.
        // IDOR по конкретным URL продолжает проверяться отдельным модулем.
        val scanTarget = origin.trimEnd('/')

        val scanKey =
            origin.trimEnd('/').lowercase()

        // Проверяем паузу после неудачного или прерванного запуска.
        val now = System.currentTimeMillis()
        val retryAfter = nucleiRetryAfter[scanKey]

        if (retryAfter != null) {
            if (now < retryAfter) {
                return
            }

            nucleiRetryAfter.remove(scanKey, retryAfter)
        }

        if (!nucleiScanKeys.add(scanKey)) {
            return
        }

        try {
            nucleiExecutor.execute {
                val tempFiles = mutableListOf<File>()

                var completedSuccessfully = false
                var timedOut = false
                var childProcess: Process? = null

                val startedAt = System.nanoTime()

                try {
                    if (!request.isInScope()) {
                        api.logging().logToOutput(
                            "[SCOPE] Nuclei отменён: Scope изменился " +
                                    "до запуска: ${request.url()}"
                        )
                        return@execute
                    }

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

                    val configFile =
                        File.createTempFile(
                            "autoscan_nuclei_config_",
                            ".yaml"
                        ).also { file ->
                            restrictTempFilePermissions(file)
                            tempFiles.add(file)
                            file.writeText("{}\n")
                        }

                    val templatesRoot = File(
                        System.getProperty("user.home"),
                        "nuclei-templates"
                    )

                    val command = mutableListOf(
                        nucleiPath,
                        "-u",
                        scanTarget,
                        "-jsonl",
                        "-dr",
                        "-duc",
                        "-no-interactsh",

                        // Только HTTP.
                        "-pt",
                        "http",

                        // Только нужные категории шаблонов.
                        "-t",
                        File(
                            templatesRoot,
                            "http/misconfiguration"
                        ).absolutePath,

                        "-t",
                        File(
                            templatesRoot,
                            "http/exposures"
                        ).absolutePath,

                        "-tags",
                        "misconfig,exposure",

                        // Только реальные уровни серьёзности.
                        "-severity",
                        "info,low,medium,high,critical",

                        // Быстрее завершаем медленные запросы.
                        "-timeout",
                        "3",
                        "-retries",
                        "0",

                        // Умеренно увеличиваем производительность.
                        "-rl",
                        "50",
                        "-c",
                        "40",

                        // Статистика.
                        "-stats-json",
                        "-si",
                        "10"
                    )

                    command.add("-config")
                    command.add(configFile.absolutePath)

                    api.logging().logToOutput(
                        "[NUCLEI] Host scan: $scanTarget | " +
                                "Source request: ${request.url()} | " +
                                "Rate limit: 50 req/s | " +
                                "Concurrency: 40"
                    )

                    api.logging().logToOutput(
                        "[NUCLEI-DIAG] Запуск ограниченного набора: " +
                                "http/misconfiguration + http/exposures"
                    )

                    api.logging().logToOutput(
                        "[NUCLEI-DIAG] Target: $scanTarget | " +
                                "Arguments: ${command.size}"
                    )

                    val process = ProcessBuilder(command)
                        .redirectOutput(outputFile)
                        .redirectError(errorFile)
                        .start()

                    childProcess = process

                    val finished = process.waitFor(
                        5,
                        TimeUnit.MINUTES
                    )

                    if (!finished) {
                        timedOut = true

                        process.destroy()

                        if (!process.waitFor(2, TimeUnit.SECONDS)) {
                            process.destroyForcibly()
                            process.waitFor(2, TimeUnit.SECONDS)
                        }

                        nucleiRetryAfter[scanKey] =
                            System.currentTimeMillis() +
                                    TimeUnit.MINUTES.toMillis(5)

                        // Читаем stderr: именно туда Nuclei пишет статистику.
                        val stderrLines =
                            runCatching {
                                errorFile.readLines()
                            }.getOrDefault(emptyList())

                        // Статистика Nuclei хранится в JSONL в stderr.
                        val statsLines = stderrLines.filter { line ->
                            line.contains("\"requests\"") &&
                                    line.contains("\"total\"")
                        }

                        val latestStats = statsLines.lastOrNull()

                        val statsSummary =
                            latestStats?.let { line ->
                                runCatching {
                                    val node = mapper.readTree(line)

                                    "Duration=${node.path("duration").asText()} | " +
                                            "Progress=${node.path("percent").asText()}% | " +
                                            "Requests=${node.path("requests").asText()}/" +
                                            "${node.path("total").asText()} | " +
                                            "RPS=${node.path("rps").asText()} | " +
                                            "Errors=${node.path("errors").asText()} | " +
                                            "Matched=${node.path("matched").asText()}"
                                }.getOrDefault("Не удалось разобрать статистику")
                            } ?: "Статистика JSON не найдена"

                        // Считаем только JSON-результаты, а не все строки stdout.
                        val resultCount =
                            runCatching {
                                outputFile.useLines { lines ->
                                    lines.count { line ->
                                        runCatching {
                                            val node = mapper.readTree(line)
                                            node.isObject && node.has("info")
                                        }.getOrDefault(false)
                                    }
                                }
                            }.getOrDefault(0)

                        // Последние строки stderr — вместо первых.
                        val stderrTail =
                            stderrLines.takeLast(12)
                                .joinToString(" | ")

                        val safeDiagnostic =
                            stderrTail
                                .replace(
                                    Regex(
                                        "(?i)(authorization\\s*[:=]\\s*)[^,;|]+"
                                    ),
                                    "$1[REDACTED]"
                                )
                                .replace(
                                    Regex(
                                        "(?i)(cookie\\s*[:=]\\s*)[^,;|]+"
                                    ),
                                    "$1[REDACTED]"
                                )
                                .replace(
                                    Regex(
                                        "(?i)Bearer\\s+[A-Za-z0-9._~+/-]+=*"
                                    ),
                                    "Bearer [REDACTED]"
                                )
                                .takeLast(2500)

                        api.logging().logToOutput(
                            "[NUCLEI-DIAG] " +
                                    "stderr bytes=${errorFile.length()} | " +
                                    "output bytes=${outputFile.length()} | " +
                                    "stats lines=${statsLines.size} | " +
                                    "JSON findings=$resultCount"
                        )

                        api.logging().logToOutput(
                            "[NUCLEI-DIAG] Latest stats: $statsSummary"
                        )

                        api.logging().logToOutput(
                            "[NUCLEI-DIAG] stderr tail: " +
                                    safeDiagnostic.ifBlank {
                                        "(пусто)"
                                    }
                        )

                    } else {
                        val exitCode = process.exitValue()

                        if (exitCode != 0) {
                            val errorText =
                                errorFile.readText()
                                    .trim()
                                    .take(500)

                            nucleiRetryAfter[scanKey] =
                                System.currentTimeMillis() +
                                        TimeUnit.MINUTES.toMillis(1)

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
                    }

                    // Разбираем результаты, даже если процесс завершился
                    // по таймауту: найденные до остановки совпадения сохраняются.

                    var findingsCount = 0
                    var infoCount = 0
                    var suppressedInfoCount = 0

                    outputFile.forEachLine { line ->
                        if (line.isBlank()) {
                            return@forEachLine
                        }

                        try {
                            val jsonNode = mapper.readTree(line)
                            val info = jsonNode["info"]

                            val severity =
                                info?.get("severity")
                                    ?.asText()
                                    ?.uppercase()
                                    ?: "UNKNOWN"

                            val name =
                                info?.get("name")
                                    ?.asText()
                                    ?: "Unknown"

                            val templateId =
                                jsonNode["template-id"]
                                    ?.asText()
                                    ?: "unknown"

                            val matchedAt =
                                jsonNode["matched-at"]
                                    ?.asText()
                                    ?: request.url()

                            val matcherName =
                                jsonNode["matcher-name"]
                                    ?.asText()
                                    ?.takeIf { it.isNotBlank() }
                                    ?: "n/a"

                            val metricsVerification =
                                if (
                                    templateId.equals(
                                        "prometheus-metrics",
                                        ignoreCase = true
                                    )
                                ) {
                                    verifyUnauthenticatedPrometheusMetrics(
                                        api = api,
                                        sourceRequest = request,
                                        matchedAt = matchedAt
                                    )
                                } else {
                                    null
                                }

                            metricsVerification?.let { verification ->
                                api.logging().logToOutput(
                                    "[NUCLEI] Prometheus anonymous check: " +
                                            if (verification.confirmed) {
                                                "CONFIRMED"
                                            } else {
                                                "NOT CONFIRMED"
                                            }
                                )
                            }

                            val findingDetails =
                                "$name\nTemplate: $templateId\nMatcher: $matcherName"

                            when (severity) {
                                "INFO" -> {
                                    val matcherName =
                                        jsonNode.path("matcher-name")
                                            .asText("n/a")
                                            .ifBlank { "n/a" }

                                    val isHstsOverHttp =
                                        templateId.equals(
                                            "http-missing-security-headers",
                                            ignoreCase = true
                                        ) &&
                                                matcherName.equals(
                                                    "strict-transport-security",
                                                    ignoreCase = true
                                                ) &&
                                                matchedAt.startsWith(
                                                    "http://",
                                                    ignoreCase = true
                                                )

                                    if (isHstsOverHttp) {
                                        suppressedInfoCount++

                                        api.logging().logToOutput(
                                            "[NUCLEI] INFO пропущен: HSTS неприменим " +
                                                    "к HTTP | URL: $matchedAt"
                                        )

                                        return@forEachLine
                                    }

                                    infoCount++

                                    val rawResponse =
                                        jsonNode.path("response").asText("")

                                    val responseStatus =
                                        Regex(
                                            """(?im)^HTTP/\d(?:\.\d)?\s+(\d{3})\b"""
                                        )
                                            .find(rawResponse)
                                            ?.groupValues
                                            ?.getOrNull(1)
                                            ?.toIntOrNull()

                                    val responseCode =
                                        jsonNode.path("status_code")
                                            .asInt(0)
                                            .takeIf { it in 100..599 }
                                            ?: jsonNode.path("status-code")
                                                .asInt(0)
                                                .takeIf { it in 100..599 }
                                            ?: responseStatus
                                                ?.takeIf { it in 100..599 }
                                            ?: 0

                                    val responseStatusLabel =
                                        responseCode
                                            .takeIf { it in 100..599 }
                                            ?.toString()
                                            ?: "unknown"

                                    val extractedResults =
                                        jsonNode.path("extracted-results")
                                            .takeIf { it.isArray }
                                            ?.map { it.asText() }
                                            ?.filter { it.isNotBlank() }
                                            .orEmpty()

                                    val curlCommand =
                                        jsonNode.path("curl-command")
                                            .asText("")
                                            .take(2000)

                                    val details = buildString {
                                        appendLine("Scanner: Nuclei")
                                        appendLine("Category: Informational")
                                        appendLine("Name: $name")
                                        appendLine("Template: $templateId")
                                        appendLine("Matcher: $matcherName")
                                        appendLine("Matched URL: $matchedAt")
                                        appendLine("HTTP status: $responseStatusLabel")

                                        if (extractedResults.isNotEmpty()) {
                                            appendLine()
                                            appendLine("Extracted results:")

                                            extractedResults.take(10).forEach {
                                                appendLine("- ${it.take(500)}")
                                            }
                                        }

                                        if (curlCommand.isNotBlank()) {
                                            appendLine()
                                            appendLine("Reproduction command:")
                                            appendLine(curlCommand)
                                        }

                                        appendLine()
                                        appendLine(
                                            "Информационный результат Nuclei. " +
                                                    "Сам по себе не подтверждает уязвимость."
                                        )
                                    }.trimEnd()

                                    dashboard.addFinding(
                                        VulnerabilityFinding(
                                            url = matchedAt,
                                            type = "Nuclei Info",
                                            severity = "Info",
                                            details = details,
                                            request = request,
                                            statusCode = responseCode
                                        )
                                    )

                                    api.logging().logToOutput(
                                        "[NUCLEI] INFO обработан: $name | " +
                                                "Template: $templateId | " +
                                                "Matcher: $matcherName | URL: $matchedAt"
                                    )
                                }

                                "UNKNOWN" -> {
                                    api.logging().logToOutput(
                                        "[NUCLEI] Неизвестный severity: " +
                                                "$templateId"
                                    )
                                }

                                "LOW", "MEDIUM", "HIGH", "CRITICAL" -> {
                                    findingsCount++

                                    val matcherName =
                                        jsonNode.path("matcher-name")
                                            .asText("")
                                            .ifBlank { "n/a" }

                                    val extractedResults =
                                        jsonNode.path("extracted-results")
                                            .takeIf { it.isArray }
                                            ?.map { it.asText() }
                                            ?.filter { it.isNotBlank() }
                                            .orEmpty()

                                    val curlCommand =
                                        jsonNode.path("curl-command")
                                            .asText("")
                                            .take(2000)

                                    val rawResponse =
                                        jsonNode.path("response").asText("")

                                    val responseStatus =
                                        Regex(
                                            """(?im)^HTTP/\d(?:\.\d)?\s+(\d{3})\b"""
                                        )
                                            .find(rawResponse)
                                            ?.groupValues
                                            ?.getOrNull(1)
                                            ?.toIntOrNull()

                                    val responseCode =
                                        jsonNode.path("status_code")
                                            .asInt(0)
                                            .takeIf { it in 100..599 }
                                            ?: jsonNode.path("status-code")
                                                .asInt(0)
                                                .takeIf { it in 100..599 }
                                            ?: responseStatus
                                                ?.takeIf { it in 100..599 }
                                            ?: 0

                                    val details = buildString {
                                        appendLine("Scanner: Nuclei")
                                        appendLine("Severity: $severity")
                                        appendLine("Name: $name")
                                        appendLine("Template: $templateId")
                                        appendLine("Matcher: $matcherName")
                                        appendLine("Matched URL: $matchedAt")
                                        val responseStatusLabel =
                                            responseCode
                                                .takeIf { it in 100..599 }
                                                ?.toString()
                                                ?: "unknown"

                                        appendLine("HTTP status: $responseStatusLabel")

                                        if (extractedResults.isNotEmpty()) {
                                            appendLine()
                                            appendLine("Extracted results:")

                                            extractedResults.take(10).forEach {
                                                appendLine("- ${it.take(500)}")
                                            }
                                        }

                                        if (curlCommand.isNotBlank()) {
                                            appendLine()
                                            appendLine("Reproduction command:")
                                            appendLine(curlCommand)
                                        }

                                        appendLine()
                                        appendLine(
                                            "Finding получен внешним Nuclei-шаблоном. " +
                                                    "Перед устранением проверьте доступность " +
                                                    "ресурса и необходимость его публичной экспозиции."
                                        )
                                    }.trimEnd()

                                    api.logging().logToOutput(
                                        "[NUCLEI] НАЙДЕНО: [$severity] $name | " +
                                                "Template: $templateId | " +
                                                "Matcher: $matcherName | " +
                                                "URL: $matchedAt"
                                    )

                                    val isConfirmedPrometheus =
                                        templateId.equals("prometheus-metrics", ignoreCase = true) &&
                                                severity == "MEDIUM" &&
                                                metricsVerification?.confirmed == true

                                    if (isConfirmedPrometheus) {
                                        publishNucleiPrometheusIssue(
                                            api = api,
                                            matchedAt = matchedAt,
                                            verification = metricsVerification
                                        )

                                        api.logging().logToOutput(
                                            "[NUCLEI] Подтверждённый Prometheus исключён из Dashboard: $matchedAt"
                                        )
                                    } else {
                                        val enrichedDetails =
                                            if (metricsVerification?.confirmed == true) {
                                                "$details\n\n${metricsVerification.details}"
                                            } else {
                                                details
                                            }

                                        dashboard.addFinding(
                                            VulnerabilityFinding(
                                                url = matchedAt,
                                                type = "Nuclei",
                                                severity = severity,
                                                details = enrichedDetails,
                                                request = request,
                                                statusCode = responseCode
                                            )
                                        )
                                    }
                                }
                            }

                        } catch (_: Exception) {
                            // Неподходящая строка JSONL.
                        }
                    }

                    val finalStats =
                        runCatching {
                            errorFile.readLines()
                                .lastOrNull { line ->
                                    line.contains("\"requests\"") &&
                                            line.contains("\"total\"")
                                }
                        }.getOrNull()

                    val statsSummary =
                        finalStats?.let { line ->
                            runCatching {
                                val stats = mapper.readTree(line)

                                // При штатном завершении процесса прогресс всегда 100%.
                                val progress =
                                    if (timedOut) {
                                        stats.path("percent").asText("0")
                                    } else {
                                        "100"
                                    }

                                "Requests=${stats.path("requests").asText()}/" +
                                        "${stats.path("total").asText()} | " +
                                        "RPS=${stats.path("rps").asText()} | " +
                                        "Errors=${stats.path("errors").asText()} | " +
                                        "Matched=${stats.path("matched").asText()} | " +
                                        "Progress=$progress%"
                            }.getOrDefault(
                                if (timedOut) {
                                    "Статистика недоступна"
                                } else {
                                    "Progress=100% | Статистика недоступна"
                                }
                            )
                        } ?: if (timedOut) {
                            "Статистика недоступна"
                        } else {
                            "Progress=100% | Статистика недоступна"
                        }

                    if (timedOut) {
                        // Частичные результаты уже обработаны и добавлены в Dashboard.
                        // Не снимаем паузу повторного запуска после таймаута.
                        api.logging().logToOutput(
                            "[NUCLEI] Таймаут: $scanTarget | " +
                                    "Частичные результаты сохранены | " +
                                    "Уязвимости: $findingsCount | " +
                                    "INFO в Dashboard: $infoCount | " +
                                    "INFO пропущено: $suppressedInfoCount | " +
                                    statsSummary
                        )
                    } else {
                        // Успех фиксируем только после штатного завершения с Exit code 0.
                        completedSuccessfully = true
                        nucleiRetryAfter.remove(scanKey)

                        api.logging().logToOutput(
                            "[NUCLEI] Завершено: $scanTarget | " +
                                    "Уязвимости: $findingsCount | " +
                                    "INFO совпадений обработано: $infoCount | " +
                                    "INFO пропущено: $suppressedInfoCount | " +
                                    statsSummary +
                                    " | Exit code: 0"
                        )
                    }

                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()

                    nucleiRetryAfter[scanKey] =
                        System.currentTimeMillis() +
                                TimeUnit.MINUTES.toMillis(1)

                    api.logging().logToOutput(
                        "[NUCLEI] Выполнение прервано: " +
                                "${e.message}"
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
                    nucleiRetryAfter[scanKey] =
                        System.currentTimeMillis() +
                                TimeUnit.MINUTES.toMillis(1)

                    api.logging().logToOutput(
                        "[NUCLEI] Ошибка: " +
                                (e.message ?: e.javaClass.simpleName)
                    )

                } finally {
                    // Не оставляем работающий дочерний процесс.
                    childProcess?.let { process ->
                        if (process.isAlive) {
                            process.destroy()

                            val stopped = try {
                                process.waitFor(2, TimeUnit.SECONDS)
                            } catch (_: InterruptedException) {
                                false
                            }

                            if (!stopped) {
                                process.destroyForcibly()
                            }
                        }
                    }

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

            nucleiRetryAfter[scanKey] =
                System.currentTimeMillis() +
                        TimeUnit.SECONDS.toMillis(30)

            api.logging().logToOutput(
                "[NUCLEI] Очередь заполнена. Проверка пропущена: " +
                        request.url()
            )
        }
    }
}