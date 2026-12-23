DROP TABLE IF EXISTS security_alerts CASCADE;
DROP TABLE IF EXISTS password_history CASCADE;
DROP TABLE IF EXISTS password_entries CASCADE;
DROP TABLE IF EXISTS categories CASCADE;
DROP TABLE IF EXISTS users CASCADE;

CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(100) NOT NULL,
    master_password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE categories (
    id SERIAL PRIMARY KEY,
    user_id INT NOT NULL,
    name VARCHAR(50) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE password_entries (
    id SERIAL PRIMARY KEY,
    user_id INT NOT NULL,
    category_id INT,
    service_name VARCHAR(100) NOT NULL,
    login_username VARCHAR(100) NOT NULL,
    encrypted_password TEXT NOT NULL,
    created_year INT NOT NULL,
    created_month INT NOT NULL,
    created_day INT NOT NULL,
    created_time TIME DEFAULT CURRENT_TIME,
    updated_year INT NOT NULL,
    updated_month INT NOT NULL,
    updated_day INT NOT NULL,
    updated_time TIME DEFAULT CURRENT_TIME,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (category_id) REFERENCES categories(id) ON DELETE SET NULL
);

CREATE TABLE password_history (
    id SERIAL PRIMARY KEY,
    entry_id INT NOT NULL,
    changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    note VARCHAR(255),
    FOREIGN KEY (entry_id) REFERENCES password_entries(id) ON DELETE CASCADE
);

CREATE TABLE security_alerts (
    id SERIAL PRIMARY KEY,
    entry_id INT NOT NULL,
    alert_type VARCHAR(50) NOT NULL,
    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    is_resolved BOOLEAN DEFAULT FALSE,
    FOREIGN KEY (entry_id) REFERENCES password_entries(id) ON DELETE CASCADE
);


INSERT INTO users (username, email, master_password_hash, created_at) VALUES
('ivan_ivanov', 'ivan@example.com', 'hash_master_ivan', '2026-12-10 13:45:33'),
('petr_petrov', 'petr@example.com', 'hash_master_petr', '2024-09-12 16:23:10');

INSERT INTO categories (user_id, name) VALUES
(1, 'Работа'),
(1, 'Соцсети'),
(1, 'Финансы');

INSERT INTO password_entries (user_id, category_id, service_name, login_username, encrypted_password,
    created_year, created_month, created_day, created_time,
    updated_year, updated_month, updated_day, updated_time) VALUES
(1, 1, 'GitHub', 'admin_user', 'enc_github_pass_123', 2024, 1, 10, '18:40:53', 2024, 10, 15, '18:40:53'),
(1, 2, 'VK', 'admin_user', '123', 2023, 5, 15, '14:45:43', 2023, 5, 15, '14:45:43'),
(1, 2, 'Telegram', 'ivan_tg', 'enc_tg_pass_789', 2024, 10, 1, '13:24:46', 2024, 11, 20, '05:11:56'),
(1, 3, 'Sberbank', 'Georgiy', 'lusen89', 2021, 6, 30, '12:34:14', 2021, 6, 30, '12:34:14'),
(1, NULL, 'Yandex', 'kelly_v343', '73847p5n', 2020, 1, 24, '10:46:12', 2026, 12, 11, '23:04:01'),
(1, 3, 'Ula', 'Oleshka', '123', 2019, 8, 12, '02:12:56', 2019, 8, 24, '09:23:16'),
(1, NULL, 'Invitro', 'Aleks_ula', 'gyug87tgyui76@', 2026, 9, 7, '18:40:53', 2026, 12, 11, '23:04:19'),
(1, NULL, 'hh.ru', 'Zoro0_o', 'jdf', 2026, 12, 11, '19:46:48', 2026, 12, 11, '19:46:48'),
(1, 2, 'RuTube', 'Luka56_yap', 'jdhjsk094@', 2026, 12, 11, '22:50:31', 2026, 12, 11, '22:50:31'),
(1, 1, 'Yand', 'loloshka', 'y4grg6tfeu4f', 2026, 12, 12, '13:43:03', 2026, 12, 12, '13:43:43'),
(2, NULL, 'You_Tube', 'Lplipop', 'odhdhgkdw3rwr4#', 2026, 12, 12, '20:45:20', 2026, 12, 12, '20:45:20'),
(2, 3, 'Sbar', 'JelluA_63', 'jsheu8r4', 2026, 12, 12, '21:09:27', 2026, 12, 12, '21:09:27'),
(2, 2, 'Ula', 'Luka_0)', 'hjgurhiugh', 2026, 12, 12, '21:14:37', 2026, 12, 12, '21:14:37');

INSERT INTO password_history (entry_id, changed_at, note) VALUES
(1, '2024-06-10 10:00:00', 'Плановая смена каждые полгода'),
(1, '2024-10-15 14:30:00', 'Смена после обновления политик безопасности'),
(2, '2023-10-15 09:00:00', 'Смена после утечки данных на форуме');

INSERT INTO security_alerts (entry_id, alert_type, detected_at, is_resolved) VALUES
(2, 'weak_password', '2024-11-01 10:00:00', TRUE),
(2, 'data_breach', '2024-11-05 12:00:00', FALSE),
(4, 'weak_password', '2026-12-10 15:56:04', TRUE),
(10, 'data_breach', '2026-12-10 16:43:25', FALSE),
(11, 'weak_password', '2026-12-10 17:10:55', TRUE),
(12, 'weak_password', '2026-12-10 17:41:19', TRUE),
(8, 'weak_password', '2026-12-10 17:42:55', FALSE),
(9, 'weak_password', '2026-12-11 19:46:48', TRUE);