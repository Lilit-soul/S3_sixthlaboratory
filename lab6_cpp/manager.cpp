#include <iostream>
#include <string>
#include <vector>
#include <cctype>
#include <optional>
#include <map>
#include <pqxx/pqxx>
using namespace std;

class PasswordManager {
private:
    pqxx::connection conn;
    int current_user_id;

    size_t utf8_length(const string& s) {
        size_t len = 0;
        for (size_t i = 0; i < s.size(); ++i) {
            if ((s[i] & 0xC0) != 0x80) ++len;
        }
        return len;
    }

    void printCell(const string& val, size_t width) {
        size_t visual_len = utf8_length(val);
        if (visual_len > width - 3) {
            size_t byte_pos = 0;
            size_t char_count = 0;
            while (byte_pos < val.size() && char_count < width - 3) {
                if ((val[byte_pos] & 0xC0) != 0x80) ++char_count;
                byte_pos++;
            }
            string trimmed = val.substr(0, byte_pos) + "...";
            cout << left << trimmed;
            cout << string(width - (width - 3 + 3), ' ');
        } else {
            cout << left << val;
            if (visual_len < width) cout << string(width - visual_len, ' ');
        }
    }

    map<int, int> printTableWithNumbers(const pqxx::result& res, const vector<string>& headers, const vector<size_t>& widths) {
        map<int, int> row_to_id;
        if (res.empty()) {
            cout << "  [Результатов не найдено]\n";
            return row_to_id;
        }
        size_t total_width = 0;
        for (size_t w : widths) total_width += w;
        
        cout << left << "№";
        cout << string(widths[0] - 2, ' ');
        for (size_t i = 0; i < headers.size(); ++i) {
            cout << left << headers[i];
            size_t visual_len = utf8_length(headers[i]);
            if (visual_len < widths[i + 1]) cout << string(widths[i + 1] - visual_len, ' ');
            else cout << " ";
        }
        cout << "\n" << string(total_width, '-') << "\n";
        
        for (size_t r = 0; r < res.size(); ++r) {
            const auto& row = res[r];
            int real_id = row[0].as<int>();
            row_to_id[r + 1] = real_id;
            
            string num_str = to_string(r + 1);
            cout << left << num_str;
            cout << string(widths[0] - num_str.length(), ' ');
            
            for (size_t i = 0; i < row.size(); ++i) {
                string val = row[i].is_null() ? "Пусто" : row[i].as<string>();
                printCell(val, widths[i + 1]);
            }
            cout << "\n";
        }
        cout << string(total_width, '-') << "\n";
        return row_to_id;
    }

    void printTable(const pqxx::result& res, const vector<string>& headers) {
        vector<size_t> default_widths(headers.size(), 25);
        printTable(res, headers, default_widths);
    }

    void printTable(const pqxx::result& res, const vector<string>& headers, const vector<size_t>& widths) {
        if (res.empty()) {
            cout << "  [Результатов не найдено]\n";
            return;
        }
        size_t total_width = 0;
        for (size_t w : widths) total_width += w;
        
        for (size_t i = 0; i < headers.size(); ++i) {
            cout << left << headers[i];
            size_t visual_len = utf8_length(headers[i]);
            if (visual_len < widths[i]) cout << string(widths[i] - visual_len, ' ');
            else cout << " ";
        }
        cout << "\n" << string(total_width, '-') << "\n";
        
        for (const auto& row : res) {
            for (size_t i = 0; i < row.size(); ++i) {
                string val = row[i].is_null() ? "Пусто" : row[i].as<string>();
                printCell(val, widths[i]);
            }
            cout << "\n";
        }
        cout << string(total_width, '-') << "\n";
    }

    void selectUser() {
        pqxx::work txn(conn);
        string sql = "SELECT id, username, email FROM users ORDER BY id ASC";
        pqxx::result res = txn.exec(sql);
        
        if (res.empty()) {
            cout << "В базе нет пользователей!\n";
            txn.commit();
            exit(1);
        }
        
        cout << "\n ___Выберите пользователя___\n" << endl;
        for (const auto& row : res) {
            cout << "[" << row[0].as<int>() << "] " 
                 << row[1].as<string>() 
                 << " (" << row[2].as<string>() << ")\n";
        }
        
        cout << "\nВведите ID пользователя: ";
        int user_id;
        if (!(cin >> user_id)) {
            cin.clear();
            cin.ignore();
            cout << "Ошибка ввода!\n";
            txn.commit();
            exit(1);
        }
        cin.ignore();
        
        string check_sql = "SELECT username FROM users WHERE id = $1";
        pqxx::result check_res = txn.exec_params(check_sql, user_id);
        
        if (check_res.empty()) {
            cout << "Пользователь с ID " << user_id << " не найден!\n";
            txn.commit();
            exit(1);
        }
        
        current_user_id = user_id;
        cout << "Работаем с пользователем: " << check_res[0][0].as<string>() << "\n\n";
        txn.commit();
    }

public:
    PasswordManager(const string& connStr) : conn(connStr) {
        if (!conn.is_open()) throw runtime_error("Не удалось подключиться к базе данных!");
        cout << "Успешное подключение к PostgreSQL.\n";
        selectUser();
    }

    void query1_showAllPasswords() {
        pqxx::work txn(conn);
        string sql = R"(
            SELECT
                pe.id,
                pe.service_name,
                pe.login_username,
                c.name AS category_name,
                TO_CHAR(MAKE_DATE(pe.updated_year, pe.updated_month, pe.updated_day), 'YYYY-MM-DD') || ' ' || TO_CHAR(pe.updated_time, 'HH24:MI:SS') AS updated_at,
                CASE
                    WHEN sa.id IS NOT NULL THEN 'Небезопасный'
                    ELSE 'Безопасный'
                END AS status
            FROM password_entries pe
            LEFT JOIN categories c ON pe.category_id = c.id
            LEFT JOIN security_alerts sa ON pe.id = sa.entry_id
                AND sa.alert_type = 'weak_password'
                AND sa.is_resolved = FALSE
            WHERE pe.user_id = $1
            ORDER BY pe.id ASC
        )";
        pqxx::result res = txn.exec_params(sql, current_user_id);
        printTableWithNumbers(res, {"ID", "Сервис", "Логин", "Категория", "Обновлен", "Статус"}, {4, 6, 20, 20, 20, 25, 15});
        txn.commit();
    }

    void query2_reusedLogins() {
        pqxx::work txn(conn);
        string sql = R"(
            SELECT login_username, COUNT(DISTINCT service_name) AS service_count,
                   STRING_AGG(DISTINCT service_name, ', ') AS services
            FROM password_entries
            WHERE user_id = $1 AND login_username IS NOT NULL
            GROUP BY login_username
            HAVING COUNT(DISTINCT service_name) > 1
        )";
        pqxx::result res = txn.exec_params(sql, current_user_id);
        printTable(res, {"Логин", "Кол-во сервисов", "Сервисы"}, {20, 15, 40});
        txn.commit();
    }

    void query3_oldPasswords() {
        pqxx::work txn(conn);
        string sql = R"(
            SELECT service_name, login_username,
                   MAKE_DATE(updated_year, updated_month, updated_day)::text AS updated_date,
                   CURRENT_DATE - MAKE_DATE(updated_year, updated_month, updated_day) AS days_since_update
            FROM password_entries
            WHERE user_id = $1
              AND (CURRENT_DATE - MAKE_DATE(updated_year, updated_month, updated_day)) > 180
            ORDER BY days_since_update DESC
        )";
        pqxx::result res = txn.exec_params(sql, current_user_id);
        printTable(res, {"Сервис", "Логин", "Обновлен", "Дней назад"}, {20, 20, 15, 12});
        txn.commit();
    }

    void query4_threatSummary() {
        pqxx::work txn(conn);
        string sql = R"(
            SELECT 
                CASE sa.alert_type
                    WHEN 'weak_password' THEN 'Слабый пароль'
                    WHEN 'data_breach' THEN 'Утечка данных'
                    ELSE sa.alert_type
                END AS alert_type,
                COUNT(*) AS alert_count
            FROM security_alerts sa
            JOIN password_entries pe ON sa.entry_id = pe.id
            WHERE pe.user_id = $1 AND sa.is_resolved = FALSE
            GROUP BY sa.alert_type
            ORDER BY alert_count DESC
        )";
        pqxx::result res = txn.exec_params(sql, current_user_id);
        printTable(res, {"Тип угрозы", "Количество"});
        txn.commit();
    }

    void query5_activeCategory() {
        pqxx::work txn(conn);
        string sql = R"(
            SELECT c.name AS category_name, COUNT(pe.id) AS recent_changes
            FROM categories c
            JOIN password_entries pe ON c.id = pe.category_id
            WHERE c.user_id = $1
              AND MAKE_DATE(pe.updated_year, pe.updated_month, pe.updated_day) > CURRENT_DATE - INTERVAL '30 days'
            GROUP BY c.name
            ORDER BY recent_changes DESC
            LIMIT 1
        )";
        pqxx::result res = txn.exec_params(sql, current_user_id);
        printTable(res, {"Категория", "Изменений за месяц"}, {20, 18});
        txn.commit();
    }

    void query6_topChangedServices() {
        pqxx::work txn(conn);
        string sql = R"(
            SELECT pe.service_name, COUNT(ph.id) AS total_changes
            FROM password_entries pe
            JOIN password_history ph ON pe.id = ph.entry_id
            WHERE pe.user_id = $1
            GROUP BY pe.service_name
            ORDER BY total_changes DESC
            LIMIT 3
        )";
        pqxx::result res = txn.exec_params(sql, current_user_id);
        printTable(res, {"Сервис", "Всего изменений"}, {20, 18});
        txn.commit();
    }

    void query7_securityRating() {
        pqxx::work txn(conn);
        string sql = R"(
            SELECT
                u.username,
                (SELECT COUNT(*) FROM password_entries WHERE user_id = u.id) AS total_passwords,
                (SELECT COUNT(*) FROM password_entries WHERE user_id = u.id AND category_id IS NULL) AS uncategorized,
                (SELECT COUNT(*) FROM security_alerts sa JOIN password_entries pe ON sa.entry_id = pe.id
                 WHERE pe.user_id = u.id AND sa.is_resolved = FALSE) AS active_alerts
            FROM users u WHERE u.id = $1
        )";
        pqxx::result res = txn.exec_params(sql, current_user_id);
        printTable(res, {"Пользователь", "Всего паролей", "Без категории", "Активных угроз"}, {20, 14, 14, 16});
        txn.commit();
    }

    void query8_smartSearch() {
        string search_term;
        cout << "Введите текст для поиска (ID, сервис, логин или категория): ";
        getline(cin, search_term);
        if (search_term.empty()) return;
        pqxx::work txn(conn);
        string sql = R"(
            SELECT
                pe.id,
                pe.service_name,
                pe.login_username,
                c.name AS category_name,
                TO_CHAR(MAKE_DATE(pe.updated_year, pe.updated_month, pe.updated_day), 'YYYY-MM-DD') || ' ' || TO_CHAR(pe.updated_time, 'HH24:MI:SS') AS updated_at
            FROM password_entries pe
            LEFT JOIN categories c ON pe.category_id = c.id
            WHERE pe.user_id = $2
              AND (
                  pe.id::text ILIKE $1
                  OR pe.service_name ILIKE $1
                  OR pe.login_username ILIKE $1
                  OR c.name ILIKE $1
              )
            ORDER BY pe.id ASC
        )";
        string pattern = "%" + search_term + "%";
        pqxx::result res = txn.exec_params(sql, pattern, current_user_id);
        printTableWithNumbers(res, {"ID", "Сервис", "Логин", "Категория", "Обновлен"}, {4, 6, 20, 20, 20, 25});
        txn.commit();
    }

    void query9_passwordsByMonth() {
        pqxx::work txn(conn);
        string sql = R"(
            SELECT
                created_year AS "Год",
                created_month AS "Месяц",
                CASE created_month
                    WHEN 1 THEN 'Январь'
                    WHEN 2 THEN 'Февраль'
                    WHEN 3 THEN 'Март'
                    WHEN 4 THEN 'Апрель'
                    WHEN 5 THEN 'Май'
                    WHEN 6 THEN 'Июнь'
                    WHEN 7 THEN 'Июль'
                    WHEN 8 THEN 'Август'
                    WHEN 9 THEN 'Сентябрь'
                    WHEN 10 THEN 'Октябрь'
                    WHEN 11 THEN 'Ноябрь'
                    WHEN 12 THEN 'Декабрь'
                END AS "Название",
                COUNT(*) AS "Кол-во паролей"
            FROM password_entries
            WHERE user_id = $1
            GROUP BY created_year, created_month
            ORDER BY created_year ASC, created_month ASC
        )";
        pqxx::result res = txn.exec_params(sql, current_user_id);
        printTable(res, {"Год", "Месяц", "Название", "Кол-во паролей"}, {8, 10, 15, 16});
        txn.commit();
    }

    void query10_resolveAlerts() {
        pqxx::work txn(conn);
        string sql = R"(
            UPDATE security_alerts
            SET is_resolved = TRUE
            WHERE entry_id IN (
                SELECT id FROM password_entries
                WHERE MAKE_DATE(updated_year, updated_month, updated_day) > CURRENT_DATE - INTERVAL '7 days' AND user_id = $1
            )
            AND alert_type = 'weak_password' AND is_resolved = FALSE
            RETURNING id, entry_id
        )";
        pqxx::result res = txn.exec_params(sql, current_user_id);
        cout << "  [Успешно закрыто алертов: " << res.size() << "]\n";
        txn.commit();
    }

    void query11_addNewEntry() {
        string service, login, password, category_str;
        std::optional<int> category_id;
        
        cout << "Введите название сервиса: ";
        getline(cin, service);
        cout << "Введите логин: ";
        getline(cin, login);
        cout << "Введите зашифрованный пароль: ";
        getline(cin, password);
        cout << "Введите ID категории (1-Работа, 2-Соцсети, 3-Финансы) или Enter для пропуска: ";
        getline(cin, category_str);
        
        if (!category_str.empty()) {
            try { 
                int cat_id = std::stoi(category_str);
                pqxx::work txn_check(conn);
                string check_sql = "SELECT id FROM categories WHERE id = $1";
                pqxx::result check_res = txn_check.exec_params(check_sql, cat_id);
                if (check_res.empty()) {
                    cout << "Категория не найдена или не принадлежит вам. Запись будет создана без категории.\n";
                } else {
                    category_id = cat_id;
                }
                txn_check.commit();
            }
            catch (...) { 
                cout << "Ошибка: некорректный ID категории. Запись будет создана без категории.\n"; 
            }
        }
        
        bool is_weak = false;
        if (password.length() < 8) is_weak = true;
        bool has_digit = false;
        for (char c : password) { if (isdigit(c)) { has_digit = true; break; } }
        if (!has_digit) is_weak = true;
        
        pqxx::work txn(conn);
        string sql = R"(
            INSERT INTO password_entries (
                user_id, category_id, service_name, login_username, encrypted_password,
                created_year, created_month, created_day, created_time,
                updated_year, updated_month, updated_day, updated_time
            )
            VALUES (
                $1, $2, $3, $4, $5,
                EXTRACT(YEAR FROM CURRENT_DATE)::INT, EXTRACT(MONTH FROM CURRENT_DATE)::INT, EXTRACT(DAY FROM CURRENT_DATE)::INT, CURRENT_TIME,
                EXTRACT(YEAR FROM CURRENT_DATE)::INT, EXTRACT(MONTH FROM CURRENT_DATE)::INT, EXTRACT(DAY FROM CURRENT_DATE)::INT, CURRENT_TIME
            )
            RETURNING id, service_name, created_year, created_month, created_day, TO_CHAR(created_time, 'HH24:MI:SS')
        )";
        pqxx::result res = txn.exec_params(sql, current_user_id, category_id, service, login, password);
        int new_id = res[0][0].as<int>();
        string created_date = to_string(res[0][2].as<int>()) + "-" +
                              to_string(res[0][3].as<int>()) + "-" +
                              to_string(res[0][4].as<int>()) + " " +
                              res[0][5].as<string>();
        
        if (is_weak) {
            string alert_sql = R"(
                INSERT INTO security_alerts (entry_id, alert_type, detected_at, is_resolved)
                VALUES ($1, 'weak_password', CURRENT_TIMESTAMP, FALSE)
            )";
            txn.exec_params(alert_sql, new_id);
            cout << "\n[Успешно добавлена запись: " << res[0][1].as<string>()
                 << " | Дата создания: " << created_date << "]\n";
            cout << "[ВНИМАНИЕ: Пароль слабый! Автоматически создано предупреждение в системе безопасности.]\n";
        } else {
            cout << "\n[Успешно добавлена запись: " << res[0][1].as<string>()
                 << " | Дата создания: " << created_date << "]\n";
            cout << "[Пароль надежен. Предупреждений не создано.]\n";
        }
        if (!category_id.has_value()) cout << "[Запись создана без категории.]\n";
        txn.commit();
    }

    void query12_deleteEntry() {
        pqxx::work txn(conn);
        string sql = R"(
            SELECT
                pe.id,
                pe.service_name,
                pe.login_username,
                c.name AS category_name,
                TO_CHAR(MAKE_DATE(pe.updated_year, pe.updated_month, pe.updated_day), 'YYYY-MM-DD') || ' ' || TO_CHAR(pe.updated_time, 'HH24:MI:SS') AS updated_at,
                CASE
                    WHEN sa.id IS NOT NULL THEN 'Небезопасный'
                    ELSE 'Безопасный'
                END AS status
            FROM password_entries pe
            LEFT JOIN categories c ON pe.category_id = c.id
            LEFT JOIN security_alerts sa ON pe.id = sa.entry_id
                AND sa.alert_type = 'weak_password'
                AND sa.is_resolved = FALSE
            WHERE pe.user_id = $1
            ORDER BY pe.id ASC
        )";
        pqxx::result res = txn.exec_params(sql, current_user_id);
        auto id_map = printTableWithNumbers(res, {"ID", "Сервис", "Логин", "Категория", "Обновлен", "Статус"}, {4, 6, 20, 20, 20, 25, 15});
        txn.commit();
        
        if (id_map.empty()) {
            cout << "Нечего удалять.\n";
            return;
        }
        
        int row_num;
        cout << "Введите номер записи для удаления: ";
        if (!(cin >> row_num)) {
            cin.clear();
            cin.ignore();
            cout << "Ошибка: нужно ввести число!\n";
            return;
        }
        cin.ignore();
        
        if (id_map.find(row_num) == id_map.end()) {
            cout << "Записи с таким номером нет в списке!\n";
            return;
        }
        
        int real_id = id_map[row_num];
        pqxx::work txn2(conn);
        string del_sql = R"(
            DELETE FROM password_entries
            WHERE id = $1 AND user_id = $2
            RETURNING service_name
        )";
        pqxx::result del_res = txn2.exec_params(del_sql, real_id, current_user_id);
        txn2.commit();
        
        if (del_res.size() > 0) {
            cout << "\n[Успешно удалена запись №" << row_num << ": " << del_res[0][0].as<string>() << "]\n";
        } else {
            cout << "\n[Ошибка удаления]\n";
        }
    }

    void query13_updatePassword() {
        pqxx::work txn(conn);
        string sql = R"(
            SELECT
                pe.id,
                pe.service_name,
                pe.login_username,
                c.name AS category_name,
                TO_CHAR(MAKE_DATE(pe.updated_year, pe.updated_month, pe.updated_day), 'YYYY-MM-DD') || ' ' || TO_CHAR(pe.updated_time, 'HH24:MI:SS') AS updated_at,
                CASE
                    WHEN sa.id IS NOT NULL THEN 'Небезопасный'
                    ELSE 'Безопасный'
                END AS status
            FROM password_entries pe
            LEFT JOIN categories c ON pe.category_id = c.id
            LEFT JOIN security_alerts sa ON pe.id = sa.entry_id
                AND sa.alert_type = 'weak_password'
                AND sa.is_resolved = FALSE
            WHERE pe.user_id = $1
            ORDER BY pe.id ASC
        )";
        pqxx::result res = txn.exec_params(sql, current_user_id);
        auto id_map = printTableWithNumbers(res, {"ID", "Сервис", "Логин", "Категория", "Обновлен", "Статус"}, {4, 6, 20, 20, 20, 25, 15});
        txn.commit();
        
        if (id_map.empty()) {
            cout << "Нечего обновлять.\n";
            return;
        }
        
        int row_num;
        cout << "Введите номер записи для смены пароля: ";
        if (!(cin >> row_num)) {
            cin.clear();
            cin.ignore();
            cout << "Ошибка: нужно ввести число!\n";
            return;
        }
        cin.ignore();
        
        if (id_map.find(row_num) == id_map.end()) {
            cout << "Записи с таким номером нет в списке!\n";
            return;
        }
        
        int real_id = id_map[row_num];
        string new_password;
        cout << "Введите новый пароль: ";
        getline(cin, new_password);
        
        bool is_weak = false;
        if (new_password.length() < 8) is_weak = true;
        bool has_digit = false;
        for (char c : new_password) { if (isdigit(c)) { has_digit = true; break; } }
        if (!has_digit) is_weak = true;
        
        pqxx::work txn2(conn);
        string upd_sql = R"(
            UPDATE password_entries
            SET encrypted_password = $1,
                updated_year = EXTRACT(YEAR FROM CURRENT_DATE)::INT,
                updated_month = EXTRACT(MONTH FROM CURRENT_DATE)::INT,
                updated_day = EXTRACT(DAY FROM CURRENT_DATE)::INT,
                updated_time = CURRENT_TIME
            WHERE id = $2 AND user_id = $3
            RETURNING service_name
        )";
        pqxx::result upd_res = txn2.exec_params(upd_sql, new_password, real_id, current_user_id);
        txn2.commit();
        
        if (upd_res.size() == 0) {
            cout << "\n[Запись не найдена]\n";
            return;
        }
        
        cout << "\n[Пароль успешно изменен для: " << upd_res[0][0].as<string>() << "]\n";
        
        pqxx::work txn3(conn);
        if (is_weak) {
            string alert_sql = R"(
                INSERT INTO security_alerts (entry_id, alert_type, detected_at, is_resolved)
                VALUES ($1, 'weak_password', CURRENT_TIMESTAMP, FALSE)
            )";
            txn3.exec_params(alert_sql, real_id);
            txn3.commit();
            cout << "[ВНИМАНИЕ: Новый пароль слабый! Создано предупреждение в системе безопасности.]\n";
        } else {
            string resolve_sql = R"(
                UPDATE security_alerts
                SET is_resolved = TRUE
                WHERE entry_id = $1 AND alert_type = 'weak_password' AND is_resolved = FALSE
            )";
            pqxx::result res2 = txn3.exec_params(resolve_sql, real_id);
            txn3.commit();
            cout << "[Пароль надежен. Закрыто предупреждений: " << res2.size() << "]\n";
        }
    }

    void changeUser() {
        pqxx::work txn(conn);
        string sql = "SELECT id, username, email FROM users ORDER BY id ASC";
        pqxx::result res = txn.exec(sql);
        
        if (res.empty()) {
            cout << "В базе нет пользователей!\n";
            txn.commit();
            return;
        }
        
        cout << "\n ___Смена пользователя___\n" << endl;
        cout << "Текущий пользователь: ID " << current_user_id << "\n\n";
        cout << "Доступные пользователи:\n";
        for (const auto& row : res) {
            string marker = (row[0].as<int>() == current_user_id) ? " <-- текущий" : "";
            cout << "  [" << row[0].as<int>() << "] " 
                << row[1].as<string>() 
                << " (" << row[2].as<string>() << ")" 
                << marker << "\n";
        }
        
        cout << "\nВведите ID нового пользователя (или 0 для отмены): ";
        int user_id;
        if (!(cin >> user_id)) {
            cin.clear();
            cin.ignore();
            cout << "Ошибка ввода!\n";
            txn.commit();
            return;
        }
        cin.ignore();
        
        if (user_id == 0) {
            cout << "Смена отменена.\n";
            txn.commit();
            return;
        }
        
        string check_sql = "SELECT username FROM users WHERE id = $1";
        pqxx::result check_res = txn.exec_params(check_sql, user_id);
        
        if (check_res.empty()) {
            cout << "Пользователь с ID " << user_id << " не найден!\n";
            txn.commit();
            return;
        }
        
        current_user_id = user_id;
        cout << "\nСменён пользователь на: " << check_res[0][0].as<string>() << "\n";
        cout << "Теперь вы работаете с его данными.\n\n";
        txn.commit();
    }

    void showMenu() {
        int choice;
        while (true) {
            cout << "\n   Менеджер паролей SecureVault\n";
            cout << "-----------------------------------------\n";
            cout << "[1]  Показать все пароли\n";
            cout << "[2]  Аудит: Найти переиспользуемые логины\n";
            cout << "[3]  Аудит: Найти старые пароли (> 6 мес)\n";
            cout << "[4]  Статистика: Активные угрозы\n";
            cout << "[5]  Статистика: Самая активная категория\n";
            cout << "[6]  Топ-3: Частая смена паролей\n";
            cout << "[7]  Общий рейтинг безопасности\n";
            cout << "[8]  Поиск: Умный поиск\n";
            cout << "[9]  Аналитика: Пароли по месяцам\n";
            cout << "[10] Обслуживание: Закрыть старые алерты\n";
            cout << "[11] Добавить новую запись пароля\n";
            cout << "[12] Удалить запись по номеру\n";
            cout << "[13] Изменить пароль по номеру\n";
            cout << "[14] Сменить пользователя\n";
            cout << "[0]  Выход\n" << endl;
            cout << "Выберите пункт меню: ";

            if (!(cin >> choice)) { cin.clear(); cin.ignore(); cout << "Ошибка ввода. Попробуйте снова.\n"; continue; }
            cin.ignore();

            try {
                switch (choice) {
                    case 1: query1_showAllPasswords(); break;
                    case 2: query2_reusedLogins(); break;
                    case 3: query3_oldPasswords(); break;
                    case 4: query4_threatSummary(); break;
                    case 5: query5_activeCategory(); break;
                    case 6: query6_topChangedServices(); break;
                    case 7: query7_securityRating(); break;
                    case 8: query8_smartSearch(); break;
                    case 9: query9_passwordsByMonth(); break;
                    case 10: query10_resolveAlerts(); break;
                    case 11: query11_addNewEntry(); break;
                    case 12: query12_deleteEntry(); break;
                    case 13: query13_updatePassword(); break;
                    case 14: changeUser(); break;
                    case 0: cout << "Завершение работы...\n"; return;
                    default: cout << "Неверный пункт меню.\n";
                }

            } catch (const pqxx::sql_error& e) {
                cerr << "Ошибка SQL: " << e.what() << "\n" << "Запрос: " << e.query() << "\n";
            } catch (const exception& e) {
                cerr << "Ошибка: " << e.what() << "\n";
            }
        }
    }
};

int main() {
    string connStr = "dbname=password_manager user=postgres password=alter host=localhost";
    try {
        PasswordManager manager(connStr);
        manager.showMenu();
    } catch (const exception& e) {
        cerr << "Критическая ошибка: " << e.what() << endl;
        return 1;
    }
    return 0;
}
