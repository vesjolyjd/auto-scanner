package com.example.plugin

internal object CrossAccountIdorAnalyzer {

    data class ProfileIdentity(
        val profileId: String,
        val identityMarkers: Set<String>
    )

    data class SnapshotEvidence(
        val profileId: String,
        val ownershipFields: Map<String, String>,
        val resourceIdentifiers: Map<String, String>,
        val sensitiveFields: Map<String, String>
    )

    enum class FindingType {
        CONFIRMED,
        POTENTIAL
    }

    data class FindingCandidate(
        val ownerSnapshotIndex: Int,
        val accessorSnapshotIndex: Int,
        val confirmedPath: String?,
        val sharedSensitiveData: Boolean
    ) {
        val type: FindingType
            get() = if (confirmedPath != null) {
                FindingType.CONFIRMED
            } else {
                FindingType.POTENTIAL
            }
    }

    fun analyze(
        profiles: List<ProfileIdentity>,
        successfulProfileIds: Set<String>,
        snapshots: List<SnapshotEvidence>
    ): List<FindingCandidate> {

        if (snapshots.size < 2) {
            return emptyList()
        }

        // Определяем однозначных владельцев identity markers.
        val markerOwners =
            profiles
                .filter { it.profileId in successfulProfileIds }
                .flatMap { profile ->
                    profile.identityMarkers.map { marker ->
                        marker.trim().lowercase() to profile.profileId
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

        val findings = mutableListOf<FindingCandidate>()

        for ((ownerIndex, ownerSnapshot) in snapshots.withIndex()) {

            // Находим поля владельца, подтверждённые identity markers.
            val ownOwnershipEvidence =
                ownerSnapshot.ownershipFields
                    .filterValues { value ->
                        markerOwners[value.trim().lowercase()] ==
                                ownerSnapshot.profileId
                    }

            for (
            (accessorIndex, accessorSnapshot)
            in snapshots.withIndex()
            ) {

                if (
                    accessorSnapshot.profileId ==
                    ownerSnapshot.profileId
                ) {
                    continue
                }

                // Проверяем совпадение идентификаторов одного ресурса.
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

                // Проверяем совпадение чувствительных данных.
                val sharedSensitiveData =
                    ownerSnapshot.sensitiveFields.any { (path, value) ->
                        value.isNotBlank() &&
                                accessorSnapshot.sensitiveFields[path]
                                    ?.equals(
                                        value,
                                        ignoreCase = true
                                    ) == true
                    }

                // Подтверждаем владельца по одинаковому полю
                // и уникальному identity marker.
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

                when {
                    confirmedPath != null -> {
                        findings.add(
                            FindingCandidate(
                                ownerSnapshotIndex = ownerIndex,
                                accessorSnapshotIndex = accessorIndex,
                                confirmedPath = confirmedPath,
                                sharedSensitiveData = sharedSensitiveData
                            )
                        )
                    }

                    sharedSensitiveData -> {
                        findings.add(
                            FindingCandidate(
                                ownerSnapshotIndex = ownerIndex,
                                accessorSnapshotIndex = accessorIndex,
                                confirmedPath = null,
                                sharedSensitiveData = true
                            )
                        )
                    }
                }
            }
        }

        return findings
    }
}