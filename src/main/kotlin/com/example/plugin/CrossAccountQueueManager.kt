package com.example.plugin

import java.util.LinkedHashMap

/**
 * Управление состояниями Cross-Account проверок.
 *
 * Класс не зависит от Montoya API и может тестироваться отдельно.
 */
internal class CrossAccountQueueManager(
    private val maxCompletedStates: Int = 2048,
    private val maxTriggeredOrigins: Int = 256
) {

    private val lock = Any()

    // Запросы, проверка которых сейчас выполняется.
    private val inFlightKeys = mutableSetOf<String>()

    // Запросы, повторная проверка которых ожидает выполнения.
    private val replayQueuedKeys = mutableSetOf<String>()

    // LRU-кэш успешно завершённых проверок.
    private val completedStates =
        LinkedHashMap<String, String>(16, 0.75f, true)

    // Последнее состояние профилей, для которого запускался replay.
    private val replayTriggeredStates =
        LinkedHashMap<String, String>(16, 0.75f, true)

    init {
        require(maxCompletedStates > 0) {
            "maxCompletedStates must be positive"
        }

        require(maxTriggeredOrigins > 0) {
            "maxTriggeredOrigins must be positive"
        }
    }

    /**
     * Атомарно разрешает запуск проверки запроса.
     *
     * profileState == null означает, что ещё нет двух готовых профилей.
     * В этом случае проверка может выполниться для получения SKIPPED,
     * но результат не будет сохранён как завершённый.
     */
    fun tryStartCheck(
        requestKey: String,
        profileState: String?
    ): Boolean = synchronized(lock) {

        if (
            profileState != null &&
            completedStates[requestKey] == profileState
        ) {
            return@synchronized false
        }

        inFlightKeys.add(requestKey)
    }

    /**
     * Завершает проверку и освобождает блокировку.
     *
     * completedProfileState передаётся только при успешном завершении
     * проверки и неизменившемся состоянии профилей.
     *
     * null оставляет запрос доступным для повторной проверки.
     */
    fun finishCheck(
        requestKey: String,
        completedProfileState: String? = null
    ) {
        synchronized(lock) {
            inFlightKeys.remove(requestKey)

            if (completedProfileState != null) {
                completedStates[requestKey] = completedProfileState
                trimCompletedStates()
            }
        }
    }

    /**
     * Разрешает только одну постановку replay для одного запроса.
     */
    fun tryQueueReplay(requestKey: String): Boolean =
        synchronized(lock) {
            replayQueuedKeys.add(requestKey)
        }

    /**
     * Освобождает ключ очереди после выполнения или отказа Executor.
     */
    fun finishReplayQueue(requestKey: String) {
        synchronized(lock) {
            replayQueuedKeys.remove(requestKey)
        }
    }

    /**
     * Определяет, требуется ли запуск replay для нового состояния профилей.
     *
     * Если profileState == null, прежнее состояние origin сбрасывается.
     */
    fun shouldTriggerReplay(
        origin: String,
        profileState: String?
    ): Boolean = synchronized(lock) {

        if (profileState == null) {
            replayTriggeredStates.remove(origin)
            return@synchronized false
        }

        if (replayTriggeredStates[origin] == profileState) {
            return@synchronized false
        }

        replayTriggeredStates[origin] = profileState
        trimTriggeredOrigins()

        true
    }

    /**
     * Удаляет завершённое состояние при вытеснении запроса из истории.
     */
    fun forgetCompletedState(requestKey: String) {
        synchronized(lock) {
            completedStates.remove(requestKey)
        }
    }

    private fun trimCompletedStates() {
        while (completedStates.size > maxCompletedStates) {
            val iterator = completedStates.entries.iterator()

            if (!iterator.hasNext()) {
                break
            }

            iterator.next()
            iterator.remove()
        }
    }

    private fun trimTriggeredOrigins() {
        while (replayTriggeredStates.size > maxTriggeredOrigins) {
            val iterator = replayTriggeredStates.entries.iterator()

            if (!iterator.hasNext()) {
                break
            }

            iterator.next()
            iterator.remove()
        }
    }
}