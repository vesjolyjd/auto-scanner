package com.example.plugin

import burp.api.montoya.MontoyaApi
import com.fasterxml.jackson.databind.ObjectMapper
import java.awt.*
import java.awt.datatransfer.StringSelection
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import java.io.File
import java.io.FileWriter
import java.text.SimpleDateFormat
import java.util.Date
import javax.swing.*
import javax.swing.table.AbstractTableModel
import javax.swing.table.TableRowSorter

// =========================================================================
// МОДЕЛИ И РЕНДЕРЕРЫ ТАБЛИЦЫ
// =========================================================================

// Модель данных для JTable. 'findings' сделан публичным (val) для доступа из рендерера фона
class FindingsTableModel(val findings: MutableList<VulnerabilityFinding>) : AbstractTableModel() {
    private val columns = arrayOf("#", "Type", "Severity", "URL", "Details", "Time")

    override fun getRowCount(): Int = findings.size
    override fun getColumnCount(): Int = columns.size
    override fun getColumnName(column: Int): String = columns[column]
    override fun getColumnClass(columnIndex: Int): Class<*> = when (columnIndex) {
        0 -> Int::class.javaObjectType // Integer.class для корректной числовой сортировки в JTable
        else -> String::class.java
    }

    override fun getValueAt(rowIndex: Int, columnIndex: Int): Any {
        val f = findings[rowIndex]
        val time = SimpleDateFormat("HH:mm:ss").format(Date(f.timestamp))
        return when (columnIndex) {
            0 -> rowIndex + 1
            1 -> f.type
            2 -> f.severity
            3 -> f.url
            4 -> f.details
            5 -> time
            else -> ""
        }
    }

    fun removeFinding(index: Int) {
        if (index in findings.indices) {
            findings.removeAt(index)
            fireTableRowsDeleted(index, index)
        }
    }

    fun clearAll() {
        val size = findings.size
        if (size > 0) {
            findings.clear()
            fireTableRowsDeleted(0, size - 1)
        }
    }
}

// Рендерер для раскраски текста уровня критичности (Severity) + фон строки
class SeverityCellRenderer(private val table: JTable) : javax.swing.table.DefaultTableCellRenderer() {
    override fun getTableCellRendererComponent(table: JTable?, value: Any?, isSelected: Boolean, hasFocus: Boolean, row: Int, column: Int): Component {
        val component = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column)
        val severity = value?.toString()?.uppercase() ?: ""

        // Цвет фона строки (синхронизирован с RowBackgroundRenderer)
        if (!isSelected) {
            component.background = when {
                severity.contains("CRITICAL") -> Color(255, 230, 230)
                severity.contains("HIGH") -> Color(255, 240, 220)
                severity.contains("MEDIUM") -> Color(255, 250, 220)
                severity.contains("LOW") -> Color(230, 240, 255)
                else -> Color.WHITE
            }
        } else {
            component.background = table?.selectionBackground ?: Color(200, 220, 255)
        }

        // Цвет текста Severity
        if (!isSelected) {
            component.foreground = when {
                severity.contains("CRITICAL") -> Color(220, 20, 60) // Crimson
                severity.contains("HIGH") -> Color(255, 69, 0)     // OrangeRed
                severity.contains("MEDIUM") -> Color(255, 140, 0)  // DarkOrange
                severity.contains("LOW") -> Color(30, 144, 255)    // DodgerBlue
                else -> Color.BLACK
            }
        }
        (component as JLabel).apply {
            horizontalAlignment = SwingConstants.CENTER
            font = Font("SansSerif", Font.BOLD, 11)
        }
        return component
    }
}

// Рендерер для фона строки (с tooltip для длинного текста)
class RowBackgroundRenderer(private val table: JTable) : javax.swing.table.DefaultTableCellRenderer() {
    override fun getTableCellRendererComponent(table: JTable?, value: Any?, isSelected: Boolean, hasFocus: Boolean, row: Int, column: Int): Component {
        val component = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column)
        if (!isSelected) {
            val modelRow = table?.convertRowIndexToModel(row) ?: row
            val model = table?.model as? FindingsTableModel
            val severity = model?.let { if (modelRow < it.findings.size) it.findings[modelRow].severity.uppercase() else "" } ?: ""

            component.background = when {
                severity.contains("CRITICAL") -> Color(255, 230, 230) // Light pink
                severity.contains("HIGH") -> Color(255, 240, 220)     // Light orange
                severity.contains("MEDIUM") -> Color(255, 250, 220)   // Light yellow
                severity.contains("LOW") -> Color(230, 240, 255)      // Light blue
                else -> Color.WHITE
            }
        } else {
            component.background = table?.selectionBackground ?: Color(200, 220, 255)
        }

        // Добавляем tooltip для длинного текста (URL и Details)
        if (value != null && value.toString().length > 60) {
            (component as JComponent).toolTipText = "<html><body style='width: 400px;'>${value.toString().replace("\n", "<br>")}</body></html>"
        } else {
            (component as JComponent).toolTipText = null
        }

        return component
    }
}

// Специальный рендерер для колонки Details: использует JTextArea для многострочного текста
class DetailsCellRenderer(private val table: JTable) : javax.swing.table.TableCellRenderer {

    private val textArea = JTextArea().apply {
        isOpaque = true
        lineWrap = true
        wrapStyleWord = true
        border = BorderFactory.createEmptyBorder(4, 6, 4, 6)
        font = Font("SansSerif", Font.PLAIN, 12)
        margin = Insets(2, 4, 2, 4)
    }

    override fun getTableCellRendererComponent(table: JTable?, value: Any?, isSelected: Boolean, hasFocus: Boolean, row: Int, column: Int): Component {
        // 1. Применяем цвет фона как у всей строки
        val modelRow = table?.convertRowIndexToModel(row) ?: row
        val model = table?.model as? FindingsTableModel
        val severity = model?.let { if (modelRow < it.findings.size) it.findings[modelRow].severity.uppercase() else "" } ?: ""

        textArea.background = if (!isSelected) {
            when {
                severity.contains("CRITICAL") -> Color(255, 230, 230)
                severity.contains("HIGH") -> Color(255, 240, 220)
                severity.contains("MEDIUM") -> Color(255, 250, 220)
                severity.contains("LOW") -> Color(230, 240, 255)
                else -> Color.WHITE
            }
        } else {
            table?.selectionBackground ?: Color(200, 220, 255)
        }

        textArea.foreground = if (!isSelected) Color.BLACK else table?.selectionForeground ?: Color.BLACK

        // 2. Форматируем текст: максимум 2 строки, чтобы не завышать высоту строк таблицы
        val rawText = value?.toString() ?: ""
        val lines = rawText.split("\n").filter { it.isNotBlank() }

        val maxVisibleLines = 2
        // Если строк больше 2, сокращаем и добавляем счётчик скрытых строк
        val displayText = if (lines.size > maxVisibleLines) {
            val preview = lines.take(maxVisibleLines).joinToString("\n")
            "$preview\n... и ещё ${lines.size - maxVisibleLines} строк"
        } else {
            lines.joinToString("\n")
        }

        // 3. Устанавливаем текст
        textArea.text = displayText

        // 4. Tooltip с полным текстом
        textArea.toolTipText = rawText

        return textArea
    }
}

// =========================================================================
// ГЛАВНАЯ ПАНЕЛЬ DASHBOARD
// =========================================================================

class AutoScannerDashboardPanel(private val api: MontoyaApi) : JPanel() {
    private val findingsList = java.util.concurrent.CopyOnWriteArrayList<VulnerabilityFinding>()
    private val tableModel = FindingsTableModel(findingsList)

    // Поля для панели статуса (инициализируются в init-блоке до первого использования)
    private val statusLabel: JLabel
    private val progressBar: JProgressBar
    private val queueLabel: JLabel

    // Все поля ниже изменяются только в Swing EDT.
    private val scanTotals = mutableMapOf<String, Int>()
    private val scanCompleted = mutableMapOf<String, Int>()
    private val scanUrls = mutableMapOf<String, String>()
    private val activeProgressScans = mutableSetOf<String>()

    // Сортировщик таблицы: создаётся явно, чтобы избежать unchecked-каста table.rowSorter
    private val sorter = TableRowSorter(tableModel)

    // Инициализация и настройка внешнего вида JTable
    private val table = JTable(tableModel).apply {
        autoResizeMode = JTable.AUTO_RESIZE_LAST_COLUMN
        rowHeight = 48 // Компактные строки: рендерер обрезает details до 2 видимых строк
        rowSelectionAllowed = true
        setSelectionMode(ListSelectionModel.SINGLE_SELECTION)
        tableHeader.reorderingAllowed = false
        gridColor = Color(220, 220, 220)
        setShowGrid(true)
        rowSorter = sorter // Сортировка по клику на заголовок; тот же экземпляр используется фильтрами

        // Применяем рендереры ко всем колонкам
        for (i in 0 until columnCount) {
            if (i == 4) {
                // Для Details используем умный рендерер с JTextArea
                getColumnModel().getColumn(i).cellRenderer = DetailsCellRenderer(this)
            } else if (i == 2) {
                // Для Severity используем комбинированный рендерер (фон + цвет текста)
                getColumnModel().getColumn(i).cellRenderer = SeverityCellRenderer(this)
            } else {
                // Для остальных (включая URL) используем стандартный рендерер с фоном
                getColumnModel().getColumn(i).cellRenderer = RowBackgroundRenderer(this)
            }
        }

        // Ширины колонок
        getColumnModel().getColumn(0).apply { preferredWidth = 40; maxWidth = 50 }
        getColumnModel().getColumn(1).apply { preferredWidth = 130; maxWidth = 150 }
        getColumnModel().getColumn(2).apply { preferredWidth = 80; maxWidth = 100 }
        getColumnModel().getColumn(4).preferredWidth = 500
        getColumnModel().getColumn(5).apply { preferredWidth = 80; maxWidth = 100 }
    }

    // Элементы управления (фильтры и поиск)
    private val searchField = JTextField(20)

    private val typeFilter = JComboBox(
        arrayOf(
            "All Types",
            "IDOR",
            "IDOR Confirmed",
            "IDOR Potential",
            "Nuclei",
            "Nuclei Info",
            "Info Disclosure"
        )
    )

    private val severityFilter = JComboBox(
        arrayOf("All Severities", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    )

    private val nucleiStatusLabel = JLabel()

    // Элементы статистики
    private val totalCountLabel = JLabel("Total: 0")
    private val criticalCountLabel = JLabel("Critical: 0")
    private val highCountLabel = JLabel("High: 0")
    private val mediumCountLabel = JLabel("Medium: 0")
    private val lowCountLabel = JLabel("Low: 0")

    init {
        // =========================================================================
        // Динамическое изменение размера колонки Details при двойном клике на заголовок
        // =========================================================================
        table.tableHeader.addMouseListener(object : java.awt.event.MouseAdapter() {
            override fun mouseClicked(e: java.awt.event.MouseEvent) {
                if (e.clickCount == 2) {
                    val col = table.tableHeader.columnAtPoint(e.point)
                    if (col == 4) { // Колонка Details (индекс 4)
                        var maxWidth = 350
                        for (i in 0 until table.rowCount) {
                            val renderer = table.getCellRenderer(i, col)
                            val comp = renderer.getTableCellRendererComponent(
                                table, table.getValueAt(i, col), false, false, i, col
                            )
                            maxWidth = maxOf(maxWidth, comp.preferredSize.width)
                        }
                        val targetWidth = minOf(maxWidth + 20, 800)
                        val column = table.columnModel.getColumn(col)
                        column.preferredWidth = targetWidth
                        column.width = targetWidth // Принудительно устанавливаем текущую ширину
                        table.doLayout() // Заставляем таблицу немедленно пересчитать макет
                    }
                }
            }
        })

        layout = BorderLayout()

        // =========================================================================
        // 1. Верхняя панель инструментов (Toolbar)
        // =========================================================================
        val toolBar = JToolBar().apply { isFloatable = false; border = BorderFactory.createEmptyBorder(5, 5, 5, 5) }
        searchField.toolTipText = "Поиск по URL или деталям"
        toolBar.add(JLabel("  Search: ")); toolBar.add(searchField); toolBar.add(Box.createHorizontalStrut(10))
        toolBar.add(JLabel("Type: ")); toolBar.add(typeFilter); toolBar.add(Box.createHorizontalStrut(10))
        toolBar.add(JLabel("Severity: ")); toolBar.add(severityFilter); toolBar.add(Box.createHorizontalStrut(10))
        toolBar.add(JButton("Clear All").apply { toolTipText = "Удалить все записи"; addActionListener { clearAllFindings() } })
        toolBar.add(JButton("Export JSON").apply { toolTipText = "Экспортировать находки"; addActionListener { exportToJson() } })
        toolBar.add(Box.createHorizontalGlue())

        // Кнопка открытия диалога настроек
        val settingsBtn = JButton("⚙️ Настройки").apply {
            toolTipText = "Изменить списки эвристик и правил сканера"
            addActionListener {
                val dialog = SettingsDialog(null)
                dialog.isVisible = true
            }
        }
        toolBar.add(settingsBtn)
        // Индикатор состояния внешнего инструмента
        toolBar.add(Box.createHorizontalStrut(10))
        toolBar.add(nucleiStatusLabel)

        updateNucleiStatus(ScannerConfig.isNucleiAvailable)

        add(toolBar, BorderLayout.NORTH)

        // =========================================================================
        // 2. Панель статуса и прогресса сканирования
        // =========================================================================
        val statusPanel = JPanel(BorderLayout(5, 5)).apply {
            border = BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, Color(200, 200, 200)),
                BorderFactory.createEmptyBorder(5, 10, 5, 10)
            )
            background = Color(245, 245, 245)
        }

        // Инициализируем поля класса (без val!)
        statusLabel = JLabel("🟢 Статус: Ожидание трафика...").apply {
            font = Font("SansSerif", Font.BOLD, 12)
            foreground = Color(50, 50, 50)
        }

        progressBar = JProgressBar(0, 100).apply {
            isStringPainted = true
            string = "Ожидание..."
            preferredSize = Dimension(300, 20)
        }

        queueLabel = JLabel("Активно: 0").apply {
            font = Font("SansSerif", Font.PLAIN, 11)
            foreground = Color(100, 100, 100)
            horizontalAlignment = SwingConstants.RIGHT
        }

        statusPanel.add(statusLabel, BorderLayout.WEST)
        statusPanel.add(progressBar, BorderLayout.CENTER)
        statusPanel.add(queueLabel, BorderLayout.EAST)

        // =========================================================================
        // 3. Центральная область с таблицей
        // =========================================================================
        val centerPanel = JPanel(BorderLayout())
        centerPanel.add(statusPanel, BorderLayout.NORTH)
        centerPanel.add(JScrollPane(table).apply { border = BorderFactory.createEmptyBorder() }, BorderLayout.CENTER)
        add(centerPanel, BorderLayout.CENTER)

        // =========================================================================
        // 4. Нижняя панель (Статистика + Кнопки действий)
        // =========================================================================
        val bottomPanel = JPanel(BorderLayout()).apply { border = BorderFactory.createEmptyBorder(5, 5, 5, 5) }
        val statsPanel = JPanel(FlowLayout(FlowLayout.LEFT, 10, 0)).apply {
            totalCountLabel.font = Font("SansSerif", Font.BOLD, 12)
            criticalCountLabel.foreground = Color(220, 20, 60); highCountLabel.foreground = Color(255, 69, 0)
            mediumCountLabel.foreground = Color(255, 140, 0); lowCountLabel.foreground = Color(30, 144, 255)
            add(totalCountLabel); add(JSeparator(SwingConstants.VERTICAL).apply { preferredSize = Dimension(2, 20) })
            add(criticalCountLabel); add(highCountLabel); add(mediumCountLabel); add(lowCountLabel)
        }
        bottomPanel.add(statsPanel, BorderLayout.WEST)

        val buttonsPanel = JPanel(FlowLayout(FlowLayout.RIGHT, 5, 0)).apply {
            add(JButton("Open in Repeater").apply { toolTipText = "Открыть (Enter)"; addActionListener { openSelectedInRepeater() } })
            add(JButton("Copy URL").apply { toolTipText = "Копировать URL"; addActionListener { copySelectedUrl() } })
            add(JButton("Delete").apply { toolTipText = "Удалить (Del)"; addActionListener { deleteSelected() } })
        }
        bottomPanel.add(buttonsPanel, BorderLayout.EAST)
        add(bottomPanel, BorderLayout.SOUTH)

        // =========================================================================
        // 5. Обработчики событий (Реактивность UI)
        // =========================================================================
        searchField.document.addDocumentListener(object : javax.swing.event.DocumentListener {
            override fun insertUpdate(e: javax.swing.event.DocumentEvent?) = applyFilters()
            override fun removeUpdate(e: javax.swing.event.DocumentEvent?) = applyFilters()
            override fun changedUpdate(e: javax.swing.event.DocumentEvent?) = applyFilters()
        })
        typeFilter.addActionListener { applyFilters() }
        severityFilter.addActionListener { applyFilters() }

        // Обработка мыши (двойной клик и контекстное меню)
        table.addMouseListener(object : MouseAdapter() {
            override fun mouseClicked(e: MouseEvent) {
                if (e.clickCount == 2) {
                    // Проверяем, что клик был по строке, а не по заголовку (row >= 0)
                    val row = table.rowAtPoint(e.point)
                    if (row >= 0) {
                        openSelectedInRepeater()
                    }
                }
            }
            override fun mousePressed(e: MouseEvent) = showPopup(e)
            override fun mouseReleased(e: MouseEvent) = showPopup(e)
            private fun showPopup(e: MouseEvent) {
                if (e.isPopupTrigger) {
                    val row = table.rowAtPoint(e.point)
                    if (row >= 0) {
                        table.setRowSelectionInterval(row, row)
                        JPopupMenu().apply {
                            add(JMenuItem("Open in Repeater").apply { addActionListener { openSelectedInRepeater() } })
                            add(JMenuItem("Copy URL").apply { addActionListener { copySelectedUrl() } })
                            // Копирование деталей находки
                            add(JMenuItem("Copy Details").apply {
                                addActionListener { copySelectedDetails() }
                            })
                            addSeparator()
                            add(JMenuItem("Delete").apply { addActionListener { deleteSelected() } })
                        }.show(table, e.x, e.y)
                    }
                }
            }
        })

        // Обработка клавиатуры (Enter и Delete)
        table.addKeyListener(object : java.awt.event.KeyAdapter() {
            override fun keyPressed(e: java.awt.event.KeyEvent) {
                when (e.keyCode) {
                    java.awt.event.KeyEvent.VK_ENTER -> openSelectedInRepeater()
                    java.awt.event.KeyEvent.VK_DELETE -> deleteSelected()
                }
            }
        })
    }

    // =========================================================================
    // МЕТОДЫ ДЛЯ ОБНОВЛЕНИЯ СТАТУСА (потокобезопасные с защитой от переполнения)
    // =========================================================================
    fun updateNucleiStatus(isAvailable: Boolean) {
        SwingUtilities.invokeLater {

            nucleiStatusLabel.text = if (isAvailable) {
                "🟢 Nuclei: Active"
            } else {
                "🔴 Nuclei: Disabled"
            }

            nucleiStatusLabel.toolTipText = if (isAvailable) {
                "Nuclei успешно найден и готов к работе"
            } else {
                "Nuclei не найден. Укажите путь в Настройки -> Внешние инструменты"
            }

            nucleiStatusLabel.font = Font("SansSerif", Font.PLAIN, 11)

            nucleiStatusLabel.foreground = if (isAvailable) {
                Color(0, 128, 0)
            } else {
                Color(200, 0, 0)
            }
        }
    }

    private fun refreshAggregateProgress() {
        val total = scanTotals.values.sum()
        val completed = scanCompleted.values.sum()
        val activeCount = activeProgressScans.size

        if (total <= 0) {
            progressBar.isIndeterminate = activeCount > 0
            progressBar.minimum = 0
            progressBar.maximum = 1
            progressBar.value = 0
            progressBar.string = if (activeCount > 0) {
                "Подготовка..."
            } else {
                "Ожидание..."
            }
            return
        }

        progressBar.isIndeterminate = false
        progressBar.minimum = 0
        progressBar.maximum = total
        progressBar.value = completed.coerceIn(0, total)
        progressBar.string = "$completed / $total"

        statusLabel.text = when {
            activeCount > 1 ->
                "🔍 Анализируется $activeCount URL..."

            activeCount == 1 -> {
                val scanId = activeProgressScans.first()
                val url = scanUrls[scanId].orEmpty()
                "🔍 Анализ: ${url.take(65)}${if (url.length > 65) "..." else ""}"
            }

            completed >= total ->
                "Завершено: проверено $total мутаций"

            else ->
                "Остановлено: $completed / $total мутаций"
        }
    }

    fun updateScanStatus(
        scanId: String,
        url: String,
        totalMutations: Int,
        currentQueueSize: Int
    ) {
        SwingUtilities.invokeLater {
            queueLabel.text = "Активно: $currentQueueSize"

            if (totalMutations <= 0) {
                return@invokeLater
            }

            scanTotals[scanId] = totalMutations
            scanCompleted[scanId] = 0
            scanUrls[scanId] = url
            activeProgressScans.add(scanId)

            refreshAggregateProgress()
        }
    }

    fun updateScanProgress(scanId: String, completedMutations: Int) {
        SwingUtilities.invokeLater {
            val total = scanTotals[scanId] ?: return@invokeLater

            scanCompleted[scanId] = completedMutations.coerceIn(0, total)

            refreshAggregateProgress()
        }
    }

    fun completeScanUrl(scanId: String) {
        SwingUtilities.invokeLater {
            if (scanId !in scanTotals) {
                return@invokeLater
            }

            activeProgressScans.remove(scanId)
            refreshAggregateProgress()
        }
    }

    fun finalizeScanStatus(processedCount: Int) {
        SwingUtilities.invokeLater {
            if (activeProgressScans.isNotEmpty()) {
                return@invokeLater
            }

            val total = scanTotals.values.sum()
            val completed = scanCompleted.values.sum()

            queueLabel.text = "Активно: 0"
            progressBar.isIndeterminate = false

            if (total == 0) {
                progressBar.minimum = 0
                progressBar.maximum = 1
                progressBar.value = 0
                progressBar.string = "Нет мутаций"

                statusLabel.text =
                    "Завершено: зарегистрировано $processedCount запросов; безопасных мутаций нет"
                return@invokeLater
            }

            progressBar.minimum = 0
            progressBar.maximum = total
            progressBar.value = completed.coerceIn(0, total)
            progressBar.string = "$completed / $total мутаций"

            statusLabel.text = if (completed == total) {
                "Завершено: зарегистрировано $processedCount запросов; выполнено $completed IDOR-мутаций"
            } else {
                "Анализ завершён не полностью: выполнено $completed из $total мутаций"
            }
        }
    }

    fun clearScanStatus() {
        SwingUtilities.invokeLater {
            statusLabel.text = "🟢 Статус: Ожидание трафика..."
            queueLabel.text = "Активно: 0"

            progressBar.value = 0
            progressBar.maximum = 1
            progressBar.string = "Ожидание..."
            progressBar.isIndeterminate = false

            scanTotals.clear()
            scanCompleted.clear()
            scanUrls.clear()
            activeProgressScans.clear()
        }
    }

    fun updateQueueSize(size: Int) {
        SwingUtilities.invokeLater {
            queueLabel.text = "Активно: $size"

            if (size > 0 && activeProgressScans.isEmpty()) {
                statusLabel.text = "Обработка запросов..."
                progressBar.isIndeterminate = true
                progressBar.string = "Подготовка..."
                return@invokeLater
            }

            if (size == 0 && activeProgressScans.isEmpty()) {
                progressBar.isIndeterminate = false

                if (scanTotals.isNotEmpty()) {
                    refreshAggregateProgress()
                } else {
                    statusLabel.text = "🟢 Статус: Ожидание трафика..."
                    progressBar.minimum = 0
                    progressBar.maximum = 1
                    progressBar.value = 0
                    progressBar.string = "Ожидание..."
                }
            }
        }
    }

    // =========================================================================
    // ЛОГИКА ДЕЙСТВИЙ И ФИЛЬТРАЦИИ
    // =========================================================================

    // Применение комбинированных фильтров (поиск + тип + критичность)
    private fun applyFilters() {
        val searchText = searchField.text.trim()
        val selectedType = typeFilter.selectedItem as? String ?: "All Types"
        val selectedSeverity =
            severityFilter.selectedItem as? String ?: "All Severities"

        val filters = mutableListOf<RowFilter<FindingsTableModel, Int>>()

        // Поиск по URL и Details.
        if (searchText.isNotEmpty()) {
            filters.add(
                RowFilter.regexFilter(
                    "(?i)${java.util.regex.Pattern.quote(searchText)}",
                    3,
                    4
                )
            )
        }

        // Фильтр типов.
        when (selectedType) {
            "All Types" -> Unit

            "IDOR" -> {
                filters.add(
                    RowFilter.regexFilter(
                        "^IDOR(?: Confirmed| Potential)?$",
                        1
                    )
                )
            }

            else -> {
                filters.add(
                    RowFilter.regexFilter(
                        "^${java.util.regex.Pattern.quote(selectedType)}$",
                        1
                    )
                )
            }
        }

        // Фильтр критичности.
        if (selectedSeverity != "All Severities") {
            filters.add(
                RowFilter.regexFilter(
                    "(?i)${java.util.regex.Pattern.quote(selectedSeverity)}",
                    2
                )
            )
        }

        sorter.rowFilter =
            if (filters.isEmpty()) {
                null
            } else {
                RowFilter.andFilter(filters)
            }
    }

    // Отправка выбранного запроса в Burp Repeater
    private fun openSelectedInRepeater() {
        val selectedRow = table.selectedRow
        if (selectedRow == -1) {
            JOptionPane.showMessageDialog(this, "Сначала выберите уязвимость.", "Информация", JOptionPane.INFORMATION_MESSAGE)
            return
        }
        val finding = findingsList[table.convertRowIndexToModel(selectedRow)]
        try {
            api.repeater().sendToRepeater(finding.request, "AutoScanner Finding")
            JOptionPane.showMessageDialog(this, "Отправлено в Repeater!", "Успех", JOptionPane.INFORMATION_MESSAGE)
        } catch (e: Exception) {
            JOptionPane.showMessageDialog(this, "Ошибка: ${e.message}", "Ошибка", JOptionPane.ERROR_MESSAGE)
        }
    }

    // Копирование URL в системный буфер обмена
    private fun copySelectedUrl() {
        val selectedRow = table.selectedRow; if (selectedRow == -1) return
        Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(findingsList[table.convertRowIndexToModel(selectedRow)].url), null)
    }

    // Копирование Details в системный буфер обмена
    private fun copySelectedDetails() {
        val selectedRow = table.selectedRow
        if (selectedRow == -1) return
        val modelRow = table.convertRowIndexToModel(selectedRow)
        val details = findingsList[modelRow].details
        Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(details), null)
    }

    // Удаление выбранной строки из таблицы и модели
    private fun deleteSelected() {
        val selectedRow = table.selectedRow; if (selectedRow == -1) return
        tableModel.removeFinding(table.convertRowIndexToModel(selectedRow)); updateStats()
    }

    // Полная очистка таблицы с подтверждением
    private fun clearAllFindings() {
        if (JOptionPane.showConfirmDialog(this, "Удалить все записи?", "Подтверждение", JOptionPane.YES_NO_OPTION) == JOptionPane.YES_OPTION) {
            tableModel.clearAll(); updateStats()
        }
    }

    // Экспорт всех находок в форматированный JSON-файл.
    // При включённом режиме подробного аудита формируется второй файл с полным логом шагов анализа.
    private fun exportToJson() {
        if (findingsList.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Нет данных.", "Информация", JOptionPane.INFORMATION_MESSAGE)
            return
        }
        val chooser = JFileChooser().apply { dialogTitle = "Экспорт"; selectedFile = File("autoscan_findings_${System.currentTimeMillis()}.json") }
        if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            try {
                val mapper = ObjectMapper()
                val json = mapper.writerWithDefaultPrettyPrinter().writeValueAsString(findingsList.map {
                    mapOf(
                        "url" to it.url,
                        "type" to it.type,
                        "severity" to it.severity,
                        "statusCode" to it.statusCode,
                        "responseDiff" to it.responseDiff,
                        "victimIdReflected" to it.victimIdReflected,
                        "sensitiveDataFound" to it.sensitiveDataFound,
                        "successfulVectors" to it.successfulVectors,
                        "details" to it.details,
                        "timestamp" to it.timestamp
                    )
                })
                FileWriter(chooser.selectedFile).use { it.write(json) }

                // Подробный аудит: отдельный файл со всеми записанными шагами анализа текущей сессии
                if (ScannerConfig.verboseExport) {
                    val auditFile = File(chooser.selectedFile.parentFile, "full_audit_log.json")
                    val auditJson = mapper.writerWithDefaultPrettyPrinter()
                        .writeValueAsString(MyExtension.currentInstance?.auditSnapshot().orEmpty())
                    FileWriter(auditFile).use { it.write(auditJson) }
                    JOptionPane.showMessageDialog(
                        this,
                        "Экспорт завершён!\nНаходки: ${chooser.selectedFile.name}\nПолный аудит: ${auditFile.name}",
                        "Успех",
                        JOptionPane.INFORMATION_MESSAGE
                    )
                } else {
                    JOptionPane.showMessageDialog(this, "Экспорт завершён!", "Успех", JOptionPane.INFORMATION_MESSAGE)
                }
            } catch (e: Exception) {
                JOptionPane.showMessageDialog(this, "Ошибка: ${e.message}", "Ошибка", JOptionPane.ERROR_MESSAGE)
            }
        }
    }

    // Пересчет и обновление счетчиков статистики в нижней панели
    private fun updateStats() {
        totalCountLabel.text = "Total: ${findingsList.size}"
        criticalCountLabel.text = "Critical: ${findingsList.count { it.severity.uppercase().contains("CRITICAL") }}"
        highCountLabel.text = "High: ${findingsList.count { it.severity.uppercase().contains("HIGH") }}"
        mediumCountLabel.text = "Medium: ${findingsList.count { it.severity.uppercase().contains("MEDIUM") }}"
        lowCountLabel.text = "Low: ${findingsList.count { it.severity.uppercase().contains("LOW") }}"
    }

    // Публичный метод для добавления новой находки из фонового потока (безопасно для Swing через invokeLater)
    fun addFinding(newFinding: VulnerabilityFinding) {
        SwingUtilities.invokeLater {
            val safeFinding = newFinding.copy(
                successfulVectors = newFinding.successfulVectors
                    .distinct()
                    .take(3)
            )
            // Убираем только fragment, сохраняя query-параметры ресурса.
            val findingUrl = safeFinding.url.substringBefore("#")

            // Для межаккаунтных находок учитываем направление доступа.
            val crossAccountIdentity = safeFinding.successfulVectors
                .filter {
                    it.startsWith("Cross-account:", ignoreCase = true)
                }
                .sorted()
                .joinToString("|")

            // Для Nuclei разделяем находки по идентификатору шаблона.
            // Разные matcher одного шаблона продолжают агрегироваться.
            val nucleiTemplatePattern =
                Regex("""(?im)^\s*Template:\s*([^\s]+)\s*$""")

            val isNucleiFinding =
                safeFinding.type.startsWith(
                    "Nuclei",
                    ignoreCase = true
                )

            val incomingNucleiTemplate =
                if (isNucleiFinding) {
                    nucleiTemplatePattern
                        .find(safeFinding.details)
                        ?.groupValues
                        ?.getOrNull(1)
                        ?.lowercase()
                } else {
                    null
                }

            // Ищем совпадение по URL, типу, направлению доступа
            // и шаблону Nuclei, если это внешняя находка.
            val existingIndex = findingsList.indexOfFirst { existing ->
                val existingUrl =
                    existing.url.substringBefore("#")

                val existingCrossAccountIdentity =
                    existing.successfulVectors
                        .filter {
                            it.startsWith(
                                "Cross-account:",
                                ignoreCase = true
                            )
                        }
                        .sorted()
                        .joinToString("|")

                val sameNucleiTemplate =
                    if (isNucleiFinding) {
                        val existingTemplate =
                            nucleiTemplatePattern
                                .find(existing.details)
                                ?.groupValues
                                ?.getOrNull(1)
                                ?.lowercase()

                        existingTemplate == incomingNucleiTemplate
                    } else {
                        true
                    }

                existingUrl == findingUrl &&
                        existing.type == safeFinding.type &&
                        existingCrossAccountIdentity == crossAccountIdentity &&
                        sameNucleiTemplate
            }

            if (existingIndex != -1) {
                // Если есть, объединяем детали (чтобы не плодить дубликаты в таблице)
                val existing = findingsList[existingIndex]
                val incomingDetails = safeFinding.details
                val existingDetailBlocks =
                    existing.details.split("\n• ")

                val mergedDetails = when {
                    incomingDetails.isBlank() ->
                        existing.details

                    existing.details.isBlank() ->
                        incomingDetails

                    existingDetailBlocks.any {
                        it == incomingDetails
                    } ->
                        existing.details

                    else ->
                        "${existing.details}\n• $incomingDetails"
                }
                val severityRank = mapOf(
                    "CRITICAL" to 4,
                    "HIGH" to 3,
                    "MEDIUM" to 2,
                    "LOW" to 1,
                    "INFO" to 0
                )

                val existingRank = severityRank[existing.severity.uppercase()] ?: 0
                val incomingRank = severityRank[safeFinding.severity.uppercase()] ?: 0
                val incomingIsStronger = incomingRank > existingRank
                val incomingIsAtLeastAsStrong = incomingRank >= existingRank

                val mergedFinding = existing.copy(
                    severity = if (incomingIsStronger) {
                        safeFinding.severity
                    } else {
                        existing.severity
                    },
                    details = mergedDetails,
                    request = if (incomingIsAtLeastAsStrong) {
                        safeFinding.request
                    } else {
                        existing.request
                    },
                    response = if (
                        incomingIsAtLeastAsStrong &&
                        safeFinding.response != null
                    ) {
                        safeFinding.response
                    } else {
                        existing.response
                    },
                    statusCode = if (incomingIsAtLeastAsStrong) {
                        safeFinding.statusCode
                    } else {
                        existing.statusCode
                    },
                    responseDiff = listOfNotNull(
                        existing.responseDiff,
                        safeFinding.responseDiff
                    ).maxOrNull(),
                    victimIdReflected =
                        existing.victimIdReflected || safeFinding.victimIdReflected,
                    sensitiveDataFound =
                        existing.sensitiveDataFound || safeFinding.sensitiveDataFound,
                    successfulVectors = (
                            existing.successfulVectors + safeFinding.successfulVectors
                            ).distinct().take(3)
                )

                findingsList[existingIndex] = mergedFinding
                tableModel.fireTableRowsUpdated(existingIndex, existingIndex)
            } else {
                // Если нет, добавляем новую запись
                findingsList.add(safeFinding)
                tableModel.fireTableRowsInserted(findingsList.size - 1, findingsList.size - 1)
            }
            updateStats()
        }
    }
}