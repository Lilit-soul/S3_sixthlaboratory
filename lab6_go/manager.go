package main

import (
	"bufio"
	"database/sql"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	_ "github.com/lib/pq"
)

type PasswordManager struct {
	db            *sql.DB
	currentUserID int
}

func NewPasswordManager(connStr string) (*PasswordManager, error) {
	db, err := sql.Open("postgres", connStr)
	if err != nil {
		return nil, err
	}
	if err = db.Ping(); err != nil {
		return nil, err
	}
	fmt.Println("Успешное подключение к PostgreSQL.")
	return &PasswordManager{db: db}, nil
}

func (pm *PasswordManager) selectUser() {
	query := `SELECT id, username, email FROM users ORDER BY id ASC`
	rows, err := executeQuery(pm.db, query)
	if err != nil {
		log.Fatal("Ошибка SQL:", err)
	}
	if len(rows) == 0 {
		fmt.Println("В базе нет пользователей!")
		os.Exit(1)
	}
	fmt.Println("\n___Выберите пользователя___")
	for _, row := range rows {
		fmt.Printf("[%s] %s (%s)\n", row[0], row[1], row[2])
	}
	fmt.Print("\nВведите ID пользователя: ")
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Scan()
	userIDStr := strings.TrimSpace(scanner.Text())
	userID, err := strconv.Atoi(userIDStr)
	if err != nil {
		log.Fatal("Ошибка ввода!")
	}
	var username string
	err = pm.db.QueryRow("SELECT username FROM users WHERE id = $1", userID).Scan(&username)
	if err == sql.ErrNoRows {
		log.Fatalf("Пользователь с ID %d не найден!", userID)
	} else if err != nil {
		log.Fatal("Ошибка SQL:", err)
	}
	pm.currentUserID = userID
	fmt.Printf("Работаем с пользователем: %s\n\n", username)
}

func padRight(s string, width int) string {
	visualLen := utf8.RuneCountInString(s)
	if visualLen >= width {
		return s
	}
	return s + strings.Repeat(" ", width-visualLen)
}

func printCell(val string, width int) {
	visualLen := utf8.RuneCountInString(val)
	if visualLen > width-3 {
		runes := []rune(val)
		trimmed := string(runes[:width-3]) + "..."
		fmt.Print(trimmed)
	} else {
		fmt.Print(padRight(val, width))
	}
}

func executeQuery(db *sql.DB, query string, args ...interface{}) ([][]string, error) {
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var results [][]string
	for rows.Next() {
		rawValues := make([]sql.RawBytes, len(cols))
		scanArgs := make([]interface{}, len(cols))
		for i := range rawValues {
			scanArgs[i] = &rawValues[i]
		}
		if err := rows.Scan(scanArgs...); err != nil {
			return nil, err
		}
		row := make([]string, len(cols))
		for i, raw := range rawValues {
			if raw == nil {
				row[i] = ""
			} else {
				row[i] = string(raw)
			}
		}
		results = append(results, row)
	}
	return results, rows.Err()
}

func (pm *PasswordManager) printTableWithNumbers(rows [][]string, headers []string, widths []int) map[int]int {
	rowToID := make(map[int]int)
	if len(rows) == 0 {
		fmt.Println("  [Результатов не найдено]")
		return rowToID
	}
	totalWidth := 0
	for _, w := range widths {
		totalWidth += w
	}
	fmt.Print(padRight("№", widths[0]))
	for i, h := range headers {
		fmt.Print(padRight(h, widths[i+1]))
	}
	fmt.Println()
	fmt.Println(strings.Repeat("-", totalWidth))
	for r, row := range rows {
		realID, _ := strconv.Atoi(row[0])
		rowToID[r+1] = realID
		numStr := strconv.Itoa(r + 1)
		fmt.Print(padRight(numStr, widths[0]))
		for i, val := range row {
			if val == "" {
				val = "Пусто"
			}
			printCell(val, widths[i+1])
		}
		fmt.Println()
	}
	fmt.Println(strings.Repeat("-", totalWidth))
	return rowToID
}

func (pm *PasswordManager) printTable(rows [][]string, headers []string, widths []int) {
	if len(rows) == 0 {
		fmt.Println("  [Результатов не найдено]")
		return
	}
	totalWidth := 0
	for _, w := range widths {
		totalWidth += w
	}
	for i, h := range headers {
		fmt.Print(padRight(h, widths[i]))
	}
	fmt.Println()
	fmt.Println(strings.Repeat("-", totalWidth))
	for _, row := range rows {
		for i, val := range row {
			if val == "" {
				val = "Пусто"
			}
			printCell(val, widths[i])
		}
		fmt.Println()
	}
	fmt.Println(strings.Repeat("-", totalWidth))
}

func (pm *PasswordManager) query1ShowAllPasswords() {
	query := `SELECT pe.id, pe.service_name, pe.login_username, c.name AS category_name, TO_CHAR(MAKE_DATE(pe.updated_year, pe.updated_month, pe.updated_day), 'YYYY-MM-DD') || ' ' || TO_CHAR(pe.updated_time, 'HH24:MI:SS') AS updated_at, CASE WHEN sa.id IS NOT NULL THEN 'Небезопасный' ELSE 'Безопасный' END AS status FROM password_entries pe LEFT JOIN categories c ON pe.category_id = c.id LEFT JOIN security_alerts sa ON pe.id = sa.entry_id AND sa.alert_type = 'weak_password' AND sa.is_resolved = FALSE WHERE pe.user_id = $1 ORDER BY pe.id ASC`
	rows, err := executeQuery(pm.db, query, pm.currentUserID)
	if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	pm.printTableWithNumbers(rows, []string{"ID", "Сервис", "Логин", "Категория", "Обновлен", "Статус"}, []int{4, 6, 20, 20, 20, 25, 15})
}

func (pm *PasswordManager) query2ReusedLogins() {
	query := `SELECT login_username, COUNT(DISTINCT service_name) AS service_count, STRING_AGG(DISTINCT service_name, ', ') AS services FROM password_entries WHERE user_id = $1 AND login_username IS NOT NULL GROUP BY login_username HAVING COUNT(DISTINCT service_name) > 1`
	rows, err := executeQuery(pm.db, query, pm.currentUserID)
	if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	pm.printTable(rows, []string{"Логин", "Кол-во сервисов", "Сервисы"}, []int{20, 15, 40})
}

func (pm *PasswordManager) query3OldPasswords() {
	query := `SELECT service_name, login_username, MAKE_DATE(updated_year, updated_month, updated_day)::text AS updated_date, CURRENT_DATE - MAKE_DATE(updated_year, updated_month, updated_day) AS days_since_update FROM password_entries WHERE user_id = $1 AND (CURRENT_DATE - MAKE_DATE(updated_year, updated_month, updated_day)) > 180 ORDER BY days_since_update DESC`
	rows, err := executeQuery(pm.db, query, pm.currentUserID)
	if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	pm.printTable(rows, []string{"Сервис", "Логин", "Обновлен", "Дней назад"}, []int{20, 20, 15, 12})
}

func (pm *PasswordManager) query4ThreatSummary() {
	query := `SELECT CASE sa.alert_type WHEN 'weak_password' THEN 'Слабый пароль' WHEN 'data_breach' THEN 'Утечка данных' ELSE sa.alert_type END AS alert_type, COUNT(*) AS alert_count FROM security_alerts sa JOIN password_entries pe ON sa.entry_id = pe.id WHERE pe.user_id = $1 AND sa.is_resolved = FALSE GROUP BY sa.alert_type ORDER BY alert_count DESC`
	rows, err := executeQuery(pm.db, query, pm.currentUserID)
	if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	pm.printTable(rows, []string{"Тип угрозы", "Количество"}, []int{25, 25})
}

func (pm *PasswordManager) query5ActiveCategory() {
	query := `SELECT c.name AS category_name, COUNT(pe.id) AS recent_changes FROM categories c JOIN password_entries pe ON c.id = pe.category_id WHERE c.user_id = $1 AND MAKE_DATE(pe.updated_year, pe.updated_month, pe.updated_day) > CURRENT_DATE - INTERVAL '30 days' GROUP BY c.name ORDER BY recent_changes DESC LIMIT 1`
	rows, err := executeQuery(pm.db, query, pm.currentUserID)
	if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	pm.printTable(rows, []string{"Категория", "Изменений за месяц"}, []int{20, 18})
}

func (pm *PasswordManager) query6TopChangedServices() {
	query := `SELECT pe.service_name, COUNT(ph.id) AS total_changes FROM password_entries pe JOIN password_history ph ON pe.id = ph.entry_id WHERE pe.user_id = $1 GROUP BY pe.service_name ORDER BY total_changes DESC LIMIT 3`
	rows, err := executeQuery(pm.db, query, pm.currentUserID)
	if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	pm.printTable(rows, []string{"Сервис", "Всего изменений"}, []int{20, 18})
}

func (pm *PasswordManager) query7SecurityRating() {
	query := `SELECT u.username, (SELECT COUNT(*) FROM password_entries WHERE user_id = u.id) AS total_passwords, (SELECT COUNT(*) FROM password_entries WHERE user_id = u.id AND category_id IS NULL) AS uncategorized, (SELECT COUNT(*) FROM security_alerts sa JOIN password_entries pe ON sa.entry_id = pe.id WHERE pe.user_id = u.id AND sa.is_resolved = FALSE) AS active_alerts FROM users u WHERE u.id = $1`
	rows, err := executeQuery(pm.db, query, pm.currentUserID)
	if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	pm.printTable(rows, []string{"Пользователь", "Всего паролей", "Без категории", "Активных угроз"}, []int{20, 14, 14, 16})
}

func (pm *PasswordManager) query8SmartSearch() {
	fmt.Print("Введите текст для поиска (ID, сервис, логин или категория): ")
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		return
	}
	searchTerm := strings.TrimSpace(scanner.Text())
	if searchTerm == "" {
		return
	}
	query := `SELECT pe.id, pe.service_name, pe.login_username, c.name AS category_name, TO_CHAR(MAKE_DATE(pe.updated_year, pe.updated_month, pe.updated_day), 'YYYY-MM-DD') || ' ' || TO_CHAR(pe.updated_time, 'HH24:MI:SS') AS updated_at FROM password_entries pe LEFT JOIN categories c ON pe.category_id = c.id WHERE pe.user_id = $2 AND (pe.id::text ILIKE $1 OR pe.service_name ILIKE $1 OR pe.login_username ILIKE $1 OR c.name ILIKE $1) ORDER BY pe.id ASC`
	pattern := "%" + searchTerm + "%"
	rows, err := executeQuery(pm.db, query, pattern, pm.currentUserID)
	if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	pm.printTableWithNumbers(rows, []string{"ID", "Сервис", "Логин", "Категория", "Обновлен"}, []int{4, 6, 20, 20, 20, 25})
}

func (pm *PasswordManager) query9PasswordsByMonth() {
	query := `SELECT created_year AS "Год", created_month AS "Месяц", CASE created_month WHEN 1 THEN 'Январь' WHEN 2 THEN 'Февраль' WHEN 3 THEN 'Март' WHEN 4 THEN 'Апрель' WHEN 5 THEN 'Май' WHEN 6 THEN 'Июнь' WHEN 7 THEN 'Июль' WHEN 8 THEN 'Август' WHEN 9 THEN 'Сентябрь' WHEN 10 THEN 'Октябрь' WHEN 11 THEN 'Ноябрь' WHEN 12 THEN 'Декабрь' END AS "Название", COUNT(*) AS "Кол-во паролей" FROM password_entries WHERE user_id = $1 GROUP BY created_year, created_month ORDER BY created_year ASC, created_month ASC`
	rows, err := executeQuery(pm.db, query, pm.currentUserID)
	if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	pm.printTable(rows, []string{"Год", "Месяц", "Название", "Кол-во паролей"}, []int{8, 10, 15, 16})
}

func (pm *PasswordManager) query10ResolveAlerts() {
	query := `UPDATE security_alerts SET is_resolved = TRUE WHERE entry_id IN (SELECT id FROM password_entries WHERE MAKE_DATE(updated_year, updated_month, updated_day) > CURRENT_DATE - INTERVAL '7 days' AND user_id = $1) AND alert_type = 'weak_password' AND is_resolved = FALSE`
	result, err := pm.db.Exec(query, pm.currentUserID)
	if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	count, _ := result.RowsAffected()
	fmt.Printf("  [Успешно закрыто алертов: %d]\n", count)
}

func (pm *PasswordManager) query11AddNewEntry() {
	scanner := bufio.NewScanner(os.Stdin)
	fmt.Print("Введите название сервиса: ")
	scanner.Scan()
	service := scanner.Text()
	fmt.Print("Введите логин: ")
	scanner.Scan()
	login := scanner.Text()
	fmt.Print("Введите зашифрованный пароль: ")
	scanner.Scan()
	password := scanner.Text()
	fmt.Print("Введите ID категории (1-Работа, 2-Соцсети, 3-Финансы) или Enter для пропуска: ")
	scanner.Scan()
	categoryStr := strings.TrimSpace(scanner.Text())
	var categoryID sql.NullInt64
	if categoryStr != "" {
		id, err := strconv.Atoi(categoryStr)
		if err != nil {
			fmt.Println("Ошибка: некорректный ID категории. Запись будет создана без категории.")
		} else {
			categoryID.Int64 = int64(id)
			categoryID.Valid = true
		}
	}
	isWeak := false
	if len(password) < 8 {
		isWeak = true
	}
	hasDigit := false
	for _, c := range password {
		if c >= '0' && c <= '9' {
			hasDigit = true
			break
		}
	}
	if !hasDigit {
		isWeak = true
	}
	query := `INSERT INTO password_entries (user_id, category_id, service_name, login_username, encrypted_password, created_year, created_month, created_day, created_time, updated_year, updated_month, updated_day, updated_time) VALUES ($1, $2, $3, $4, $5, EXTRACT(YEAR FROM CURRENT_DATE)::INT, EXTRACT(MONTH FROM CURRENT_DATE)::INT, EXTRACT(DAY FROM CURRENT_DATE)::INT, CURRENT_TIME, EXTRACT(YEAR FROM CURRENT_DATE)::INT, EXTRACT(MONTH FROM CURRENT_DATE)::INT, EXTRACT(DAY FROM CURRENT_DATE)::INT, CURRENT_TIME) RETURNING id, service_name, created_year, created_month, created_day, TO_CHAR(created_time, 'HH24:MI:SS')`
	var newID int
	var createdService string
	var cYear, cMonth, cDay int
	var cTime string
	err := pm.db.QueryRow(query, pm.currentUserID, categoryID, service, login, password).Scan(&newID, &createdService, &cYear, &cMonth, &cDay, &cTime)
	if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	createdDate := fmt.Sprintf("%d-%d-%d %s", cYear, cMonth, cDay, cTime)
	if isWeak {
		alertSQL := `INSERT INTO security_alerts (entry_id, alert_type, detected_at, is_resolved) VALUES ($1, 'weak_password', CURRENT_TIMESTAMP, FALSE)`
		_, err := pm.db.Exec(alertSQL, newID)
		if err != nil {
			log.Println("Ошибка SQL:", err)
		}
		fmt.Printf("\n[Успешно добавлена запись: %s | Дата создания: %s]\n", createdService, createdDate)
		fmt.Println("[ВНИМАНИЕ: Пароль слабый! Автоматически создано предупреждение в системе безопасности.]")
	} else {
		fmt.Printf("\n[Успешно добавлена запись: %s | Дата создания: %s]\n", createdService, createdDate)
		fmt.Println("[Пароль надежен. Предупреждений не создано.]")
	}
	if !categoryID.Valid {
		fmt.Println("[Запись создана без категории.]")
	}
}

func (pm *PasswordManager) query12DeleteEntry() {
	query := `SELECT pe.id, pe.service_name, pe.login_username, c.name AS category_name, TO_CHAR(MAKE_DATE(pe.updated_year, pe.updated_month, pe.updated_day), 'YYYY-MM-DD') || ' ' || TO_CHAR(pe.updated_time, 'HH24:MI:SS') AS updated_at, CASE WHEN sa.id IS NOT NULL THEN 'Небезопасный' ELSE 'Безопасный' END AS status FROM password_entries pe LEFT JOIN categories c ON pe.category_id = c.id LEFT JOIN security_alerts sa ON pe.id = sa.entry_id AND sa.alert_type = 'weak_password' AND sa.is_resolved = FALSE WHERE pe.user_id = $1 ORDER BY pe.id ASC`
	rows, err := executeQuery(pm.db, query, pm.currentUserID)
	if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	idMap := pm.printTableWithNumbers(rows, []string{"ID", "Сервис", "Логин", "Категория", "Обновлен", "Статус"}, []int{4, 6, 20, 20, 20, 25, 15})
	if len(idMap) == 0 {
		fmt.Println("Нечего удалять.")
		return
	}
	fmt.Print("Введите номер записи для удаления: ")
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Scan()
	rowNumStr := strings.TrimSpace(scanner.Text())
	rowNum, err := strconv.Atoi(rowNumStr)
	if err != nil {
		fmt.Println("Ошибка: нужно ввести число!")
		return
	}
	realID, exists := idMap[rowNum]
	if !exists {
		fmt.Println("Записи с таким номером нет в списке!")
		return
	}
	delSQL := `DELETE FROM password_entries WHERE id = $1 AND user_id = $2 RETURNING service_name`
	var deletedService string
	err = pm.db.QueryRow(delSQL, realID, pm.currentUserID).Scan(&deletedService)
	if err == sql.ErrNoRows {
		fmt.Println("\n[Ошибка удаления]")
	} else if err != nil {
		log.Println("Ошибка SQL:", err)
	} else {
		fmt.Printf("\n[Успешно удалена запись №%d: %s]\n", rowNum, deletedService)
	}
}

func (pm *PasswordManager) query13UpdatePassword() {
	query := `SELECT pe.id, pe.service_name, pe.login_username, c.name AS category_name, TO_CHAR(MAKE_DATE(pe.updated_year, pe.updated_month, pe.updated_day), 'YYYY-MM-DD') || ' ' || TO_CHAR(pe.updated_time, 'HH24:MI:SS') AS updated_at, CASE WHEN sa.id IS NOT NULL THEN 'Небезопасный' ELSE 'Безопасный' END AS status FROM password_entries pe LEFT JOIN categories c ON pe.category_id = c.id LEFT JOIN security_alerts sa ON pe.id = sa.entry_id AND sa.alert_type = 'weak_password' AND sa.is_resolved = FALSE WHERE pe.user_id = $1 ORDER BY pe.id ASC`
	rows, err := executeQuery(pm.db, query, pm.currentUserID)
	if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	idMap := pm.printTableWithNumbers(rows, []string{"ID", "Сервис", "Логин", "Категория", "Обновлен", "Статус"}, []int{4, 6, 20, 20, 20, 25, 15})
	if len(idMap) == 0 {
		fmt.Println("Нечего обновлять.")
		return
	}
	fmt.Print("Введите номер записи для смены пароля: ")
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Scan()
	rowNumStr := strings.TrimSpace(scanner.Text())
	rowNum, err := strconv.Atoi(rowNumStr)
	if err != nil {
		fmt.Println("Ошибка: нужно ввести число!")
		return
	}
	realID, exists := idMap[rowNum]
	if !exists {
		fmt.Println("Записи с таким номером нет в списке!")
		return
	}
	fmt.Print("Введите новый пароль: ")
	scanner.Scan()
	newPassword := scanner.Text()
	isWeak := false
	if len(newPassword) < 8 {
		isWeak = true
	}
	hasDigit := false
	for _, c := range newPassword {
		if c >= '0' && c <= '9' {
			hasDigit = true
			break
		}
	}
	if !hasDigit {
		isWeak = true
	}
	updSQL := `UPDATE password_entries SET encrypted_password = $1, updated_year = EXTRACT(YEAR FROM CURRENT_DATE)::INT, updated_month = EXTRACT(MONTH FROM CURRENT_DATE)::INT, updated_day = EXTRACT(DAY FROM CURRENT_DATE)::INT, updated_time = CURRENT_TIME WHERE id = $2 AND user_id = $3 RETURNING service_name`
	var updatedService string
	err = pm.db.QueryRow(updSQL, newPassword, realID, pm.currentUserID).Scan(&updatedService)
	if err == sql.ErrNoRows {
		fmt.Println("\n[Запись не найдена]")
		return
	} else if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	fmt.Printf("\n[Пароль успешно изменен для: %s]\n", updatedService)
	if isWeak {
		alertSQL := `INSERT INTO security_alerts (entry_id, alert_type, detected_at, is_resolved) VALUES ($1, 'weak_password', CURRENT_TIMESTAMP, FALSE)`
		_, err := pm.db.Exec(alertSQL, realID)
		if err != nil {
			log.Println("Ошибка SQL:", err)
		}
		fmt.Println("[ВНИМАНИЕ: Новый пароль слабый! Создано предупреждение в системе безопасности.]")
	} else {
		resolveSQL := `UPDATE security_alerts SET is_resolved = TRUE WHERE entry_id = $1 AND alert_type = 'weak_password' AND is_resolved = FALSE`
		result, err := pm.db.Exec(resolveSQL, realID)
		if err != nil {
			log.Println("Ошибка SQL:", err)
		} else {
			count, _ := result.RowsAffected()
			fmt.Printf("[Пароль надежен. Закрыто предупреждений: %d]\n", count)
		}
	}
}

func (pm *PasswordManager) changeUser() {
	query := `SELECT id, username, email FROM users ORDER BY id ASC`
	rows, err := executeQuery(pm.db, query)
	if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	if len(rows) == 0 {
		fmt.Println("В базе нет пользователей!")
		return
	}
	fmt.Println("\n=== Смена пользователя ===")
	fmt.Printf("Текущий пользователь: ID %d\n", pm.currentUserID)
	fmt.Println("Доступные пользователи:")
	for _, row := range rows {
		marker := ""
		if row[0] == strconv.Itoa(pm.currentUserID) {
			marker = " <-- текущий"
		}
		fmt.Printf("  [%s] %s (%s)%s\n", row[0], row[1], row[2], marker)
	}
	fmt.Print("\nВведите ID нового пользователя (или 0 для отмены): ")
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Scan()
	userIDStr := strings.TrimSpace(scanner.Text())
	userID, err := strconv.Atoi(userIDStr)
	if err != nil {
		fmt.Println("Ошибка ввода!")
		return
	}
	if userID == 0 {
		fmt.Println("Смена отменена.")
		return
	}
	var username string
	err = pm.db.QueryRow("SELECT username FROM users WHERE id = $1", userID).Scan(&username)
	if err == sql.ErrNoRows {
		fmt.Printf("Пользователь с ID %d не найден!\n", userID)
		return
	} else if err != nil {
		log.Println("Ошибка SQL:", err)
		return
	}
	pm.currentUserID = userID
	fmt.Printf("\n✓ Сменён пользователь на: %s\n", username)
	fmt.Println("Теперь вы работаете с его данными.\n")
}

func (pm *PasswordManager) showMenu() {
	scanner := bufio.NewScanner(os.Stdin)
	for {
		fmt.Println("\n   Менеджер паролей SecureVault (БД)")
		fmt.Println("--------------------------------------------")
		fmt.Println("[1]  Показать все пароли")
		fmt.Println("[2]  Аудит: Найти переиспользуемые логины")
		fmt.Println("[3]  Аудит: Найти старые пароли (> 6 мес)")
		fmt.Println("[4]  Статистика: Активные угрозы")
		fmt.Println("[5]  Статистика: Самая активная категория")
		fmt.Println("[6]  Топ-3: Частая смена паролей")
		fmt.Println("[7]  Общий рейтинг безопасности")
		fmt.Println("[8]  Поиск: Умный поиск")
		fmt.Println("[9]  Аналитика: Пароли по месяцам")
		fmt.Println("[10] Обслуживание: Закрыть старые алерты")
		fmt.Println("[11] Добавить новую запись пароля")
		fmt.Println("[12] Удалить запись по номеру")
		fmt.Println("[13] Изменить пароль по номеру")
		fmt.Println("[14] Сменить пользователя")
		fmt.Println("[0]  Выход")
		fmt.Println("")
		fmt.Print("Выберите пункт меню: ")
		if !scanner.Scan() {
			break
		}
		choiceStr := strings.TrimSpace(scanner.Text())
		choice, err := strconv.Atoi(choiceStr)
		if err != nil {
			fmt.Println("Ошибка ввода. Попробуйте снова.")
			continue
		}
		fmt.Println()
		switch choice {
		case 1:
			pm.query1ShowAllPasswords()
		case 2:
			pm.query2ReusedLogins()
		case 3:
			pm.query3OldPasswords()
		case 4:
			pm.query4ThreatSummary()
		case 5:
			pm.query5ActiveCategory()
		case 6:
			pm.query6TopChangedServices()
		case 7:
			pm.query7SecurityRating()
		case 8:
			pm.query8SmartSearch()
		case 9:
			pm.query9PasswordsByMonth()
		case 10:
			pm.query10ResolveAlerts()
		case 11:
			pm.query11AddNewEntry()
		case 12:
			pm.query12DeleteEntry()
		case 13:
			pm.query13UpdatePassword()
		case 14:
			pm.changeUser()
		case 0:
			fmt.Println("Завершение работы...")
			return
		default:
			fmt.Println("Неверный пункт меню.")
		}
	}
}

func main() {
	connStr := "host=localhost user=postgres password=alter dbname=password_manager sslmode=disable"
	manager, err := NewPasswordManager(connStr)
	if err != nil {
		log.Fatalf("Критическая ошибка: %v\n", err)
	}
	defer manager.db.Close()
	manager.selectUser()
	manager.showMenu()
}