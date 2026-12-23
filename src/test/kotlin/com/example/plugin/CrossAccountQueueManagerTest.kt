package com.example.plugin

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class CrossAccountQueueManagerTest {

    @Test
    fun `same request cannot run concurrently`() {
        val manager = CrossAccountQueueManager()

        assertTrue(
            manager.tryStartCheck("GET /basket/2", "state-A")
        )

        assertFalse(
            manager.tryStartCheck("GET /basket/2", "state-A")
        )

        manager.finishCheck("GET /basket/2")

        assertTrue(
            manager.tryStartCheck("GET /basket/2", "state-A")
        )

        manager.finishCheck("GET /basket/2")
    }

    @Test
    fun `completed request is skipped for same profile state`() {
        val manager = CrossAccountQueueManager()

        assertTrue(
            manager.tryStartCheck("GET /basket/2", "state-A")
        )

        manager.finishCheck(
            requestKey = "GET /basket/2",
            completedProfileState = "state-A"
        )

        assertFalse(
            manager.tryStartCheck("GET /basket/2", "state-A")
        )
    }

    @Test
    fun `changed profile state allows a new check`() {
        val manager = CrossAccountQueueManager()

        assertTrue(
            manager.tryStartCheck("GET /basket/2", "state-A")
        )

        manager.finishCheck(
            "GET /basket/2",
            "state-A"
        )

        assertTrue(
            manager.tryStartCheck("GET /basket/2", "state-B")
        )

        manager.finishCheck("GET /basket/2")
    }

    @Test
    fun `retryable result does not mark request completed`() {
        val manager = CrossAccountQueueManager()

        assertTrue(
            manager.tryStartCheck("GET /basket/2", "state-A")
        )

        // null означает, что проверка не завершилась успешно.
        manager.finishCheck(
            requestKey = "GET /basket/2",
            completedProfileState = null
        )

        assertTrue(
            manager.tryStartCheck("GET /basket/2", "state-A")
        )

        manager.finishCheck("GET /basket/2")
    }

    @Test
    fun `replay queue rejects duplicate and releases key`() {
        val manager = CrossAccountQueueManager()

        assertTrue(
            manager.tryQueueReplay("GET /basket/2")
        )

        assertFalse(
            manager.tryQueueReplay("GET /basket/2")
        )

        manager.finishReplayQueue("GET /basket/2")

        assertTrue(
            manager.tryQueueReplay("GET /basket/2")
        )

        manager.finishReplayQueue("GET /basket/2")
    }

    @Test
    fun `replay triggers once for same profile state and resets`() {
        val manager = CrossAccountQueueManager()

        assertTrue(
            manager.shouldTriggerReplay(
                "http://localhost:3000",
                "state-A"
            )
        )

        assertFalse(
            manager.shouldTriggerReplay(
                "http://localhost:3000",
                "state-A"
            )
        )

        assertFalse(
            manager.shouldTriggerReplay(
                "http://localhost:3000",
                null
            )
        )

        assertTrue(
            manager.shouldTriggerReplay(
                "http://localhost:3000",
                "state-A"
            )
        )
    }

    @Test
    fun `completed states are limited with LRU eviction`() {
        val manager = CrossAccountQueueManager(
            maxCompletedStates = 2
        )

        assertTrue(manager.tryStartCheck("request-A", "state-1"))
        manager.finishCheck("request-A", "state-1")

        assertTrue(manager.tryStartCheck("request-B", "state-1"))
        manager.finishCheck("request-B", "state-1")

        // Обращение к A делает его наиболее недавно использованным.
        assertFalse(manager.tryStartCheck("request-A", "state-1"))

        assertTrue(manager.tryStartCheck("request-C", "state-1"))
        manager.finishCheck("request-C", "state-1")

        // B вытеснен из ограниченного кэша.
        assertTrue(manager.tryStartCheck("request-B", "state-1"))
        manager.finishCheck("request-B")
    }

    @Test
    fun `triggered origins are limited`() {
        val manager = CrossAccountQueueManager(
            maxTriggeredOrigins = 2
        )

        assertTrue(manager.shouldTriggerReplay("origin-A", "state-1"))
        assertTrue(manager.shouldTriggerReplay("origin-B", "state-1"))

        // Обращение к A обновляет его позицию в LRU.
        assertFalse(manager.shouldTriggerReplay("origin-A", "state-1"))

        assertTrue(manager.shouldTriggerReplay("origin-C", "state-1"))

        // B вытеснен, поэтому событие для него разрешено повторно.
        assertTrue(manager.shouldTriggerReplay("origin-B", "state-1"))
    }

    @Test
    fun `missing profile state does not create completed state`() {
        val manager = CrossAccountQueueManager()

        assertTrue(
            manager.tryStartCheck("GET /basket/2", null)
        )

        manager.finishCheck("GET /basket/2")

        assertTrue(
            manager.tryStartCheck("GET /basket/2", null)
        )

        manager.finishCheck("GET /basket/2")
    }

    @Test
    fun `forget completed state permits recheck`() {
        val manager = CrossAccountQueueManager()

        assertTrue(
            manager.tryStartCheck("GET /basket/2", "state-A")
        )

        manager.finishCheck(
            "GET /basket/2",
            "state-A"
        )

        assertFalse(
            manager.tryStartCheck("GET /basket/2", "state-A")
        )

        manager.forgetCompletedState("GET /basket/2")

        assertTrue(
            manager.tryStartCheck("GET /basket/2", "state-A")
        )

        manager.finishCheck("GET /basket/2")
    }
}