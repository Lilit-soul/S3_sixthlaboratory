# Создать базу данных
psql -U postgres -c "CREATE DATABASE password_manager;"

# Применить скрипт (создает таблицы и заполняет данными)
psql -U postgres -d password_manager -f database.sql

# Запуск C++
cd cpp
g++ manager.cpp -o manager -lpqxx -lpq -std=c++17
./manager

# Запуск Go
cd go
go run manager.go