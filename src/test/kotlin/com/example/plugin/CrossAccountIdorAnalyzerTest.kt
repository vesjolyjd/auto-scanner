package com.example.plugin

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class CrossAccountIdorAnalyzerTest {

    private fun profile(
        id: String,
        vararg markers: String
    ) = CrossAccountIdorAnalyzer.ProfileIdentity(
        profileId = id,
        identityMarkers = markers.toSet()
    )

    private fun snapshot(
        profileId: String,
        ownership: Map<String, String> = emptyMap(),
        resources: Map<String, String> = emptyMap(),
        sensitive: Map<String, String> = emptyMap()
    ) = CrossAccountIdorAnalyzer.SnapshotEvidence(
        profileId = profileId,
        ownershipFields = ownership,
        resourceIdentifiers = resources,
        sensitiveFields = sensitive
    )

    @Test
    fun `foreign account receives resource with proven owner`() {

        val profiles = listOf(
            profile("A", "user-a", "alice@example.com"),
            profile("B", "user-b", "bob@example.com")
        )

        val snapshots = listOf(
            snapshot(
                profileId = "A",
                ownership = mapOf(
                    "$.data.UserId" to "user-a"
                ),
                resources = mapOf(
                    "$.data.id" to "basket-2"
                )
            ),
            snapshot(
                profileId = "B",
                ownership = mapOf(
                    "$.data.UserId" to "user-a"
                ),
                resources = mapOf(
                    "$.data.id" to "basket-2"
                )
            )
        )

        val results = CrossAccountIdorAnalyzer.analyze(
            profiles = profiles,
            successfulProfileIds = setOf("A", "B"),
            snapshots = snapshots
        )

        assertEquals(1, results.size)

        val finding = results.single()

        assertEquals(
            CrossAccountIdorAnalyzer.FindingType.CONFIRMED,
            finding.type
        )

        assertEquals("A", snapshots[finding.ownerSnapshotIndex].profileId)
        assertEquals("B", snapshots[finding.accessorSnapshotIndex].profileId)

        assertEquals("$.data.UserId", finding.confirmedPath)
        assertFalse(finding.sharedSensitiveData)
    }

    @Test
    fun `different resources are not IDOR`() {

        val profiles = listOf(
            profile("A", "user-a"),
            profile("B", "user-b")
        )

        val snapshots = listOf(
            snapshot(
                "A",
                ownership = mapOf("$.data.UserId" to "user-a"),
                resources = mapOf("$.data.id" to "basket-2")
            ),
            snapshot(
                "B",
                ownership = mapOf("$.data.UserId" to "user-a"),
                resources = mapOf("$.data.id" to "basket-6")
            )
        )

        val results = CrossAccountIdorAnalyzer.analyze(
            profiles,
            setOf("A", "B"),
            snapshots
        )

        assertTrue(results.isEmpty())
    }

    @Test
    fun `shared sensitive data without proven owner is potential in both directions`() {

        val profiles = listOf(
            profile("A", "user-a"),
            profile("B", "user-b")
        )

        val snapshots = listOf(
            snapshot(
                profileId = "A",
                ownership = mapOf(
                    "$.data.UserId" to "unknown-owner"
                ),
                resources = mapOf(
                    "$.data.id" to "basket-2"
                ),
                sensitive = mapOf(
                    "$.data.email" to "alice@example.com"
                )
            ),
            snapshot(
                profileId = "B",
                ownership = mapOf(
                    "$.data.UserId" to "unknown-owner"
                ),
                resources = mapOf(
                    "$.data.id" to "basket-2"
                ),
                sensitive = mapOf(
                    "$.data.email" to "alice@example.com"
                )
            )
        )

        val results = CrossAccountIdorAnalyzer.analyze(
            profiles,
            setOf("A", "B"),
            snapshots
        )

        assertEquals(2, results.size)

        assertTrue(
            results.all {
                it.type == CrossAccountIdorAnalyzer.FindingType.POTENTIAL
            }
        )

        assertTrue(results.all { it.confirmedPath == null })
        assertTrue(results.all { it.sharedSensitiveData })

        assertEquals(
            setOf(0 to 1, 1 to 0),
            results.map {
                it.ownerSnapshotIndex to it.accessorSnapshotIndex
            }.toSet()
        )
    }

    @Test
    fun `ambiguous identity marker cannot confirm IDOR`() {

        val profiles = listOf(
            profile("A", "shared-user"),
            profile("B", "shared-user")
        )

        val snapshots = listOf(
            snapshot(
                "A",
                ownership = mapOf(
                    "$.data.UserId" to "shared-user"
                ),
                resources = mapOf(
                    "$.data.id" to "basket-2"
                )
            ),
            snapshot(
                "B",
                ownership = mapOf(
                    "$.data.UserId" to "shared-user"
                ),
                resources = mapOf(
                    "$.data.id" to "basket-2"
                )
            )
        )

        val results = CrossAccountIdorAnalyzer.analyze(
            profiles,
            setOf("A", "B"),
            snapshots
        )

        assertTrue(results.isEmpty())
    }

    @Test
    fun `matching sensitive data without matching resource is not potential`() {

        val profiles = listOf(
            profile("A", "user-a"),
            profile("B", "user-b")
        )

        val snapshots = listOf(
            snapshot(
                "A",
                resources = mapOf("$.data.id" to "basket-2"),
                sensitive = mapOf(
                    "$.data.email" to "alice@example.com"
                )
            ),
            snapshot(
                "B",
                resources = mapOf("$.data.id" to "basket-6"),
                sensitive = mapOf(
                    "$.data.email" to "alice@example.com"
                )
            )
        )

        val results = CrossAccountIdorAnalyzer.analyze(
            profiles,
            setOf("A", "B"),
            snapshots
        )

        assertTrue(results.isEmpty())
    }

    @Test
    fun `one successful snapshot is insufficient`() {

        val profiles = listOf(
            profile("A", "user-a"),
            profile("B", "user-b")
        )

        val snapshots = listOf(
            snapshot(
                "A",
                ownership = mapOf("$.data.UserId" to "user-a"),
                resources = mapOf("$.data.id" to "basket-2")
            )
        )

        val results = CrossAccountIdorAnalyzer.analyze(
            profiles,
            setOf("A", "B"),
            snapshots
        )

        assertTrue(results.isEmpty())
    }

    @Test
    fun `identity markers are normalized before matching`() {

        val profiles = listOf(
            profile("A", " User-A "),
            profile("B", " User-B ")
        )

        val snapshots = listOf(
            snapshot(
                "A",
                ownership = mapOf(
                    "$.data.UserId" to "USER-A"
                ),
                resources = mapOf(
                    "$.data.id" to "Basket-X"
                )
            ),
            snapshot(
                "B",
                ownership = mapOf(
                    "$.data.UserId" to "user-a"
                ),
                resources = mapOf(
                    "$.data.id" to "basket-x"
                )
            )
        )

        val results = CrossAccountIdorAnalyzer.analyze(
            profiles,
            setOf("A", "B"),
            snapshots
        )

        assertEquals(1, results.size)
        assertEquals(
            CrossAccountIdorAnalyzer.FindingType.CONFIRMED,
            results.single().type
        )
    }
}