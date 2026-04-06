# Manual Map Injector

## 🇷🇺 Описание

Manual Map Injector — это инструмент для инжекта DLL в процесс без использования `LoadLibrary`.
Вместо стандартного метода загрузки используется ручное отображение (manual mapping), что позволяет обходить некоторые защиты и детекты.

## ⚙️ Возможности

* Инжект DLL без `LoadLibrary`
* Ручной маппинг PE (Portable Executable)
* Поддержка x64
* Минимальные зависимости
* Работа с памятью процесса напрямую

## 🧠 Как это работает

Инжектор:

1. Читает DLL файл
2. Аллоцирует память в целевом процессе
3. Копирует секции PE
4. Выполняет релокации
5. Резолвит импорты
6. Вызывает Entry Point

## 🚀 Использование

1. Скомпилировать проект (Release x64)
2. Запустить от имени администратора
3. Указать процесс и DLL для инжекта

## ⚠️ Важно

* Использовать только в образовательных целях
* Может детектиться античитами
* Требуются права администратора

## 📁 Структура проекта

* `shell code loader.cpp` — основной код инжектора


---

# 🇬🇧 Description

Manual Map Injector is a tool for injecting DLLs into a process without using `LoadLibrary`.
Instead, it uses manual mapping, which can bypass certain protections and detection mechanisms.

## ⚙️ Features

* DLL injection without `LoadLibrary`
* Manual PE (Portable Executable) mapping
* x64 support
* Minimal dependencies
* Direct process memory manipulation

## 🧠 How it works

The injector:

1. Reads the DLL file
2. Allocates memory in the target process
3. Copies PE sections
4. Performs relocations
5. Resolves imports
6. Calls the Entry Point

## 🚀 Usage

1. Build the project (Release x64)
2. Run as administrator
3. Select target process and DLL

## ⚠️ Disclaimer

* For educational purposes only
* May be detected by anti-cheat systems
* Requires administrator privileges

## 📁 Project structure

* `shell code loader.cpp` — main injector code

