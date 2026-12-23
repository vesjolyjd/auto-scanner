package com.example.plugin
import java.util.concurrent.CopyOnWriteArraySet

/**
 * Централизованная конфигурация сканера.
 */
object ScannerConfig {

    private fun <T> concurrentMutableSetOf(vararg values: T): MutableSet<T> {
        return CopyOnWriteArraySet(values.toList())
    }

    // ================================================================
    // 1. Маркеры аутентификации
    // ================================================================

    val authMarkers = concurrentMutableSetOf(
        "token", "session", "jwt", "authorization", "apikey", "api_key",
        "access_token", "refresh_token", "auth", "bearer", "connect.sid"
    )

    // ================================================================
    // 2. Чувствительные поля
    // ================================================================

    val sensitiveDataFields = setOf(
        "email", "emailaddress",
        "phone", "phonenumber", "mobile", "mobilephone",
        "address", "streetaddress", "postalcode", "zipcode",
        "firstname", "lastname", "fullname",
        "dateofbirth", "birthdate", "dob",
        "ssn", "socialsecuritynumber",
        "nationalid", "passportnumber",
        "iban", "bankaccount", "bankaccountnumber",
        "cardnumber", "creditcardnumber", "cardholder",
        "password", "passwordhash",
        "secret", "apikey", "accesstoken", "refreshtoken"
    )

    val sensitiveFields = concurrentMutableSetOf(
        "id", "user_id", "userid", "uid",
        "account", "order", "basket",
        "profile", "role", "admin", "is_admin",
        "privilege", "type", "level",
        "customer_id", "group_id", "tenant_id",
        "org_id", "company_id",
        "owner_id", "creator_id", "employee_id"
    )

    // ================================================================
    // 3. Payloads повышения привилегий
    // ================================================================

    val privilegePayloads = concurrentMutableSetOf(
        "admin", "administrator", "root", "superuser",
        "true", "false", "1", "0", "yes", "no", "user", "guest"
    )

    // ================================================================
    // 4. ID для тестовых мутаций
    // ================================================================

    val victimIds = concurrentMutableSetOf(
        "1", "2", "999", "0", "-1",
        "admin", "root", "me", "myself", "null", "undefined", "*",
        "00000000-0000-0000-0000-000000000000"
    )

    // ================================================================
    // 5. Маркеры Info Disclosure
    // ================================================================

    val infoLeakKeywords = concurrentMutableSetOf(
        "exception", "fatal", "syntax error", "invalid query",
        "stacktrace", "stack trace", "traceback", "die(",
        "throw new", "assertion failed", "debug",
        "failed to open stream", "undefined index", "undefined variable",
        "c:\\\\", "c:/", "/var/www/", "/usr/local/", "/home/",
        "appdata", "java.lang.", "at com.", "at org.",
        "pdoexception", "sqlstate", "warning:", "notice:",
        "system.data", "namespace"
    )

    // ================================================================
    // 6. Общие ошибки
    // ================================================================

    val genericErrors = concurrentMutableSetOf(
        "unauthorized", "forbidden", "not found", "invalid token",
        "access denied", "permission denied", "csrf", "rate limit",
        "too many requests", "bad request", "method not allowed"
    )

    // ================================================================
    // 7. Публичные эндпоинты
    // ================================================================

    val publicEndpoints = concurrentMutableSetOf(
        "/health",
        "/status",
        "/version",
        "/swagger",
        "/openapi",
        "/robots.txt",
        "/sitemap.xml",
        "/public/",
        "/assets/",
        "/static/",
        "/.well-known/",
        "/favicon.ico"
    )

    // ================================================================
    // 8. Сложные идентификаторы
    // ================================================================

    val uuidRegex = Regex(
        "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    )

    val prefixedIdRegex = Regex(
        """([a-zA-Z_]+)[-_](\d+)"""
    )

    // ================================================================
    // 9. Заголовки для IDOR
    // ================================================================

    val idorHeaders = listOf(
        "X-User-Id",
        "X-UserID",
        "X-UUID",
        "X-Forwarded-User",
        "X-Authenticated-User",
        "X-Profile-Id",
        "X-Original-URL",
        "X-Rewrite-URL",
        "X-Forwarded-URL",
        "X-Forwarded-For",
        "X-Real-IP",
        "X-Custom-IP-Authorization",
        "X-Client-IP",
        "True-Client-IP",
        "X-Originating-IP",
        "X-HTTP-Method-Override",
        "X-HTTP-Method",
        "X-Method-Override"
    )

    val idorIdentityHeaders = listOf(
        "X-User-Id",
        "X-UserID",
        "X-UUID",
        "X-Forwarded-User",
        "X-Authenticated-User",
        "X-Profile-Id"
    )

    // ================================================================
    // 10. Известные ресурсные сегменты
    // ================================================================

    val idorResourceSegments = setOf(
        "user", "users",
        "account", "accounts",
        "profile", "profiles",
        "basket", "baskets",
        "cart", "carts",
        "order", "orders",
        "address", "addresses", "addresss",
        "card", "cards",
        "wallet", "wallets",
        "customer", "customers",
        "employee", "employees",
        "tenant", "tenants",
        "organization", "organizations",
        "invoice", "invoices",
        "document", "documents",
        "file", "files",
        "subscription", "subscriptions",
        "payment", "payments",
        "ticket", "tickets",
        "message", "messages",
        "item", "items",
        "resource", "resources",
        "record", "records",
        "project", "projects",
        "report", "reports",
        "task", "tasks",
        "folder", "folders",
        "workspace", "workspaces",
        "attachment", "attachments"
    )

    // ================================================================
    // 11. Внешние инструменты
    // ================================================================

    @Volatile
    var nucleiExecutablePath: String = "/usr/bin/nuclei"

    @Volatile
    var verboseExport: Boolean = false

    // ================================================================
    // 12. Фильтрация статических ресурсов
    // ================================================================

    val ignoredExtensions = setOf(
        ".js", ".css", ".png", ".jpg", ".jpeg", ".svg",
        ".woff", ".woff2", ".map", ".ico", ".txt",
        ".html", ".htm", ".xml"
    )

    val ignoredMimeTypes = setOf(
        "application/javascript",
        "text/css",
        "image/",
        "font/",
        "text/plain",
        "text/html"
    )

    // ================================================================
    // 13. Состояние внешних инструментов
    // ================================================================

    @Volatile
    var isNucleiAvailable: Boolean = false

    @Volatile
    var enableStateChangingMutations: Boolean = false

    // ================================================================
    // 14. Автоматический сбор сессий
    // ================================================================

    @Volatile
    var autoCaptureAuthProfiles: Boolean = true

    @Volatile
    var crossAccountIdorEnabled: Boolean = true

    @Volatile
    var testAuthProfiles: List<TestAuthProfile> = emptyList()

    val ownershipFieldNames = setOf(
        "user_id", "userid", "uid",
        "owner_id", "ownerid",
        "owner_user_id", "owneruserid",
        "created_by", "createdby",
        "created_by_id", "createdbyid",
        "account_id", "accountid",
        "customer_id", "customerid",
        "profile_id", "profileid",
        "tenant_id", "tenantid",
        "email", "emailaddress",
        "username", "user_name",
        "preferred_username", "sub"
    )

    val resourceIdentifierFields = setOf(
        "id", "uuid",
        "resource_id", "resourceid",
        "document_id", "documentid",
        "record_id", "recordid",
        "object_id", "objectid",
        "order_id", "orderid",
        "file_id", "fileid",
        "project_id", "projectid",
        "ticket_id", "ticketid"
    )
}