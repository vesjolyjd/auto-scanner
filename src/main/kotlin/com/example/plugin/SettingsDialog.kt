package com.example.plugin

import java.awt.*
import javax.swing.*

class SettingsDialog(parent: Frame?) :
    JDialog(parent, "Настройки эвристик сканера", true) {

    init {
        size = Dimension(650, 600)
        setLocationRelativeTo(null)
        layout = BorderLayout(10, 10)

        (contentPane as JComponent).border =
            BorderFactory.createEmptyBorder(10, 10, 10, 10)

        val tabbedPane = JTabbedPane()

        fun createConfigTab(
            title: String,
            configSet: MutableSet<String>
        ): JPanel {
            val panel = JPanel(BorderLayout())
            val textArea = JTextArea(configSet.joinToString("\n"))

            textArea.font = Font("Monospaced", Font.PLAIN, 12)
            textArea.lineWrap = true
            textArea.wrapStyleWord = true

            val scrollPane = JScrollPane(textArea).apply {
                preferredSize = Dimension(400, 300)
            }

            panel.add(JLabel(title), BorderLayout.NORTH)
            panel.add(scrollPane, BorderLayout.CENTER)

            panel.putClientProperty("textArea", textArea)
            panel.putClientProperty("configSet", configSet)

            return panel
        }

        // Основные настройки сканера.

        tabbedPane.addTab(
            "Маркеры Auth",
            createConfigTab(
                "Маркеры аутентификации (Cookie/Headers)",
                ScannerConfig.authMarkers
            )
        )

        tabbedPane.addTab(
            "Чувствительные поля",
            createConfigTab(
                "Поля для поиска в JSON и Query",
                ScannerConfig.sensitiveFields
            )
        )

        tabbedPane.addTab(
            "Пейлоады привилегий",
            createConfigTab(
                "Значения для Vertical Privilege Escalation",
                ScannerConfig.privilegePayloads
            )
        )

        tabbedPane.addTab(
            "Жертвы IDOR",
            createConfigTab(
                "Значения для подмены идентификаторов",
                ScannerConfig.victimIds
            )
        )

        tabbedPane.addTab(
            "Ключевые слова утечек",
            createConfigTab(
                "Слова, указывающие на Info Disclosure",
                ScannerConfig.infoLeakKeywords
            )
        )

        tabbedPane.addTab(
            "Безопасные ошибки",
            createConfigTab(
                "Ошибки, которые игнорируются (False Positive)",
                ScannerConfig.genericErrors
            )
        )

        tabbedPane.addTab(
            "Публичные эндпоинты",
            createConfigTab(
                "URL-адреса, которые не проверяются на IDOR",
                ScannerConfig.publicEndpoints
            )
        )

        // Автоматический сбор сессий и Cross-Account IDOR.

        val autoCaptureCheckBox = JCheckBox(
            "Автоматически собирать авторизованные сессии из Proxy",
            ScannerConfig.autoCaptureAuthProfiles
        )

        val crossAccountCheckBox = JCheckBox(
            "Включить межпользовательскую проверку IDOR",
            ScannerConfig.crossAccountIdorEnabled
        )

        val profileStatus = JTextArea(12, 40).apply {
            isEditable = false
            lineWrap = true
            wrapStyleWord = true
            font = Font("Monospaced", Font.PLAIN, 12)
            margin = Insets(8, 8, 8, 8)
        }

        fun refreshProfileStatus() {
            val profiles = ScannerConfig.testAuthProfiles.toList()

            profileStatus.text = buildString {
                appendLine("АВТОМАТИЧЕСКИ СОБРАННЫЕ СЕССИИ")
                appendLine("========================================")

                if (profiles.isEmpty()) {
                    appendLine()
                    appendLine("Сессии пока не обнаружены.")
                    appendLine()
                    appendLine("Для сбора:")
                    appendLine("1. Включи автоматический сбор.")
                    appendLine("2. Открой приложение через Burp Proxy.")
                    appendLine("3. Авторизуйся под первым аккаунтом.")
                    appendLine("4. Выйди и авторизуйся под следующим.")
                    appendLine()
                    appendLine(
                        "Открой страницу профиля каждого аккаунта, " +
                                "чтобы расширение могло получить его идентификатор."
                    )
                } else {
                    appendLine()

                    profiles.forEachIndexed { index, profile ->
                        val authMethods = buildList {
                            if (profile.cookie.isNotBlank()) {
                                add("Cookie")
                            }

                            if (profile.authorization.isNotBlank()) {
                                add("Authorization")
                            }
                        }.joinToString(" + ")

                        appendLine(
                            "${index + 1}. ${profile.displayName}"
                        )
                        appendLine("   ID: ${profile.id}")
                        appendLine(
                            "   Origin: ${profile.origin.ifBlank { "не определён" }}"
                        )
                        appendLine(
                            "   Авторизация: ${authMethods.ifBlank { "нет" }}"
                        )
                        appendLine(
                            "   Identity markers: ${profile.identityMarkers.size}"
                        )

                        appendLine(
                            if (
                                profile.isConfigured &&
                                profile.identityMarkers.isNotEmpty()
                            ) {
                                "   Статус: готов к межаккаунтной проверке"
                            } else if (profile.isConfigured) {
                                "   Статус: ожидается идентификатор пользователя"
                            } else {
                                "   Статус: нет данных авторизации"
                            }
                        )

                        appendLine()
                    }

                    val readyProfiles = profiles.count {
                        it.isConfigured &&
                                it.identityMarkers.any { marker ->
                                    marker.isNotBlank()
                                }
                    }

                    appendLine("----------------------------------------")
                    appendLine(
                        "Готовых профилей для Cross-Account: $readyProfiles"
                    )
                    appendLine(
                        "Всего собранных сессий: ${profiles.size}"
                    )
                }
            }

            profileStatus.caretPosition = 0
        }

        refreshProfileStatus()

        val refreshProfilesButton =
            JButton("Обновить список сессий").apply {
                addActionListener {
                    refreshProfileStatus()
                }
            }

        val profilesTab = JPanel(BorderLayout(8, 8))

        val profileControls = JPanel()
        profileControls.layout = BoxLayout(
            profileControls,
            BoxLayout.Y_AXIS
        )

        profileControls.add(autoCaptureCheckBox)
        profileControls.add(Box.createVerticalStrut(8))
        profileControls.add(crossAccountCheckBox)
        profileControls.add(Box.createVerticalStrut(8))
        profileControls.add(refreshProfilesButton)

        profilesTab.add(
            profileControls,
            BorderLayout.NORTH
        )

        profilesTab.add(
            JScrollPane(profileStatus),
            BorderLayout.CENTER
        )

        tabbedPane.addTab(
            "IDOR Sessions",
            profilesTab
        )

        // Внешние инструменты.

        val externalToolsPanel = JPanel(BorderLayout())
        val toolsForm = JPanel(GridBagLayout())

        val gbc = GridBagConstraints().apply {
            insets = Insets(5, 5, 5, 5)
            anchor = GridBagConstraints.WEST
            fill = GridBagConstraints.HORIZONTAL
        }

        val nucleiPathField = JTextField(
            ScannerConfig.nucleiExecutablePath,
            30
        )

        gbc.gridx = 0
        gbc.gridy = 0
        gbc.weightx = 0.0

        toolsForm.add(
            JLabel("Путь к Nuclei:"),
            gbc
        )

        gbc.gridx = 1
        gbc.weightx = 1.0

        toolsForm.add(
            nucleiPathField,
            gbc
        )

        val verboseExportCheck = JCheckBox(
            "Подробный аудит (full_audit_log.json)",
            ScannerConfig.verboseExport
        )

        gbc.gridx = 1
        gbc.gridy = 1
        gbc.weightx = 1.0

        toolsForm.add(
            verboseExportCheck,
            gbc
        )

        externalToolsPanel.add(
            toolsForm,
            BorderLayout.NORTH
        )

        tabbedPane.addTab(
            "Внешние инструменты",
            externalToolsPanel
        )

        add(
            tabbedPane,
            BorderLayout.CENTER
        )

        // Кнопки управления.

        val buttonPanel = JPanel(
            FlowLayout(FlowLayout.RIGHT)
        )

        val saveBtn = JButton("Сохранить изменения").apply {
            addActionListener {

                // Сохраняем конфигурационные списки.
                for (i in 0 until tabbedPane.tabCount) {
                    val panel =
                        tabbedPane.getComponentAt(i) as? JPanel
                            ?: continue

                    val textArea =
                        panel.getClientProperty("textArea") as? JTextArea
                            ?: continue

                    @Suppress("UNCHECKED_CAST")
                    val configSet =
                        panel.getClientProperty("configSet")
                                as? MutableSet<String>
                            ?: continue

                    configSet.clear()

                    configSet.addAll(
                        textArea.text.lines()
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                    )
                }

                // Сохраняем параметры автоматического сбора.
                ScannerConfig.autoCaptureAuthProfiles =
                    autoCaptureCheckBox.isSelected

                ScannerConfig.crossAccountIdorEnabled =
                    crossAccountCheckBox.isSelected

                // Путь к Nuclei.
                ScannerConfig.nucleiExecutablePath =
                    nucleiPathField.text.trim().ifBlank {
                        "/usr/bin/nuclei"
                    }

                ScannerConfig.verboseExport =
                    verboseExportCheck.isSelected

                // Повторная проверка внешнего инструмента.
                MyExtension.currentInstance?.resetExternalToolsState()

                val readyProfiles =
                    ScannerConfig.testAuthProfiles.count { profile ->
                        profile.isConfigured &&
                                profile.identityMarkers.any {
                                    it.isNotBlank()
                                }
                    }

                val message = buildString {
                    appendLine("Настройки успешно сохранены!")
                    appendLine()
                    appendLine(
                        "Автоматический сбор: ${
                            if (ScannerConfig.autoCaptureAuthProfiles) {
                                "включён"
                            } else {
                                "выключен"
                            }
                        }"
                    )
                    appendLine(
                        "Cross-Account IDOR: ${
                            if (ScannerConfig.crossAccountIdorEnabled) {
                                "включён"
                            } else {
                                "выключен"
                            }
                        }"
                    )
                    appendLine("Готовых профилей: $readyProfiles")
                    appendLine()
                    appendLine(
                        "Путь к Nuclei: ${ScannerConfig.nucleiExecutablePath}"
                    )

                    if (readyProfiles < 2) {
                        appendLine()
                        appendLine(
                            "Для межаккаунтной проверки необходимо " +
                                    "собрать минимум два профиля с " +
                                    "различными Identity markers."
                        )
                    }

                    appendLine()
                    append(
                        "Новые настройки применятся к следующим запросам."
                    )
                }

                JOptionPane.showMessageDialog(
                    this@SettingsDialog,
                    message,
                    "Настройки",
                    JOptionPane.INFORMATION_MESSAGE
                )

                dispose()
            }
        }

        val cancelBtn = JButton("Отмена").apply {
            addActionListener {
                dispose()
            }
        }

        buttonPanel.add(saveBtn)
        buttonPanel.add(cancelBtn)

        add(
            buttonPanel,
            BorderLayout.SOUTH
        )
    }
}