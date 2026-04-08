using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Serilog;

namespace Lab1_RegistrationValidator
{
    class Program
    {
        private static readonly HashSet<string> ForbiddenLogins = new HashSet<string>
        {
            "admin", "root", "superuser", "support", "administrator", "moderator"
        };

        static void Main(string[] args)
        {
            ConfigureLogger();

            Log.Information("Приложение запущено");

            TestRegistration("user_123", "Пароль1!", "Пароль1!");
            TestRegistration("+7-999-888-7766", "Кириллица123!", "Кириллица123!");
            TestRegistration("test@example.com", "Abcdef1!", "Abcdef1!"); // кириллицы нет
            TestRegistration("user", "пароль", "пароль"); // короткий логин и пароль
            TestRegistration("admin", "Пароль123!", "Пароль123!"); // запрещённый логин
            TestRegistration("valid_user", "Пароль123!", "Пароль123!");
            TestRegistration("valid_user", "Пароль123!", "WrongConfirm!");
            TestRegistration("test@com", "Пароль1!", "Пароль1!"); // некорректный email
            TestRegistration("+123-456-7890", "Пароль1!", "Пароль1!"); // неверный формат телефона
            TestRegistration("some_login", "пароль1", "пароль1"); // нет заглавной буквы
            TestRegistration("some_login", "ПАРОЛЬ1!", "ПАРОЛЬ1!"); // нет строчной буквы
            TestRegistration("some_login", "Пароль!", "Пароль!"); // нет цифры
            TestRegistration("some_login", "Пароль1", "Пароль1"); 

            Log.CloseAndFlush();
            Console.WriteLine("Нажмите любую клавишу для выхода...");
            Console.ReadKey();
        }

        private static void ConfigureLogger()
        {
            string template = "{Timestamp:HH:mm:ss} | [{Level:u3}] | {Message:lj}{NewLine}{Exception}";
            Log.Logger = new LoggerConfiguration()
                .MinimumLevel.Debug()
                .WriteTo.Console(outputTemplate: template)
                .WriteTo.File("C:/Users/EvseevVa/logs/log_.txt",
                    rollingInterval: RollingInterval.Day,
                    outputTemplate: template)
                .CreateLogger();
            Log.Verbose("Логгер сконфигурирован");
        }


        static void TestRegistration(string login, string password, string confirmPassword)
        {
            Console.WriteLine($"\n--- Тест: логин='{login}', пароль='{MaskPassword(password)}', подтверждение='{MaskPassword(confirmPassword)}' ---");
            var (success, message) = ValidateRegistration(login, password, confirmPassword);
            Console.WriteLine($"Результат: {(success ? "True" : "False")}, сообщение: '{message}'");
        }

        public static (bool success, string message) ValidateRegistration(string login, string password, string confirmPassword)
        {
            try
            {
                Log.Debug("Начало валидации для логина {Login}", login);

                string loginError = ValidateLogin(login);
                if (loginError != null)
                {
                    LogUnsuccessful(login, password, confirmPassword, loginError);
                    return (false, loginError);
                }

                string passwordError = ValidatePassword(password);
                if (passwordError != null)
                {
                    LogUnsuccessful(login, password, confirmPassword, passwordError);
                    return (false, passwordError);
                }

                if (password != confirmPassword)
                {
                    string error = "Пароль и подтверждение не совпадают.";
                    LogUnsuccessful(login, password, confirmPassword, error);
                    return (false, error);
                }

                LogSuccessful(login, password, confirmPassword);
                return (true, string.Empty);
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Непредвиденная ошибка при валидации");
                LogUnsuccessful(login, password, confirmPassword, $"Внутренняя ошибка: {ex.Message}");
                return (false, "Внутренняя ошибка сервера.");
            }
        }

        private static string ValidateLogin(string login)
        {
            if (string.IsNullOrEmpty(login))
                return "Логин не может быть пустым.";

            if (login.StartsWith("+"))
            {
                if (!IsValidPhone(login))
                    return "Неверный формат телефона. Ожидается +x-xxx-xxx-xxxx (например, +7-999-888-7766).";
                return null;
            }

            if (login.Contains("@"))
            {
                if (!IsValidEmail(login))
                    return "Неверный формат электронной почты.";
                return null;
            }

            if (login.Length < 5)
                return "Логин должен содержать минимум 5 символов.";

            if (!Regex.IsMatch(login, @"^[a-zA-Z0-9_]+$"))
                return "Логин может содержать только латинские буквы, цифры и знак подчёркивания.";

            if (ForbiddenLogins.Contains(login.ToLowerInvariant()))
                return "Этот логин запрещён.";

            return null;
        }

        private static bool IsValidPhone(string phone)
        {
            return Regex.IsMatch(phone, @"^\+\d{1}-\d{3}-\d{3}-\d{4}$");
        }

        private static bool IsValidEmail(string email)
        {
            return Regex.IsMatch(email, @"^[^@\s]+@[^@\s]+\.[^@\s]+$");
        }

        private static string ValidatePassword(string password)
        {
            if (string.IsNullOrEmpty(password))
                return "Пароль не может быть пустым.";

            if (password.Length < 7)
                return "Пароль должен содержать минимум 7 символов.";

            if (!Regex.IsMatch(password, @"^[А-Яа-яЁё0-9\p{P}\p{S}]+$"))
                return "Пароль должен содержать только кириллические буквы, цифры и специальные символы.";

            if (!Regex.IsMatch(password, @"[А-ЯЁ]"))
                return "Пароль должен содержать хотя бы одну заглавную кириллическую букву.";

            if (!Regex.IsMatch(password, @"[а-яё]"))
                return "Пароль должен содержать хотя бы одну строчную кириллическую букву.";

            if (!Regex.IsMatch(password, @"\d"))
                return "Пароль должен содержать хотя бы одну цифру.";

            if (!Regex.IsMatch(password, @"[^\p{L}\d]"))
                return "Пароль должен содержать хотя бы один специальный символ.";

            return null;
        }

        private static string MaskPassword(string password)
        {
            using (var sha256 = SHA256.Create())
            {
                byte[] hashBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(password));
                return Convert.ToBase64String(hashBytes).Substring(0, 8) + "...";
            }
        }

        private static void LogSuccessful(string login, string password, string confirmPassword)
        {
            string maskedPwd = MaskPassword(password);
            string maskedConfirm = MaskPassword(confirmPassword);
            Log.Information("Успешная регистрация | Логин: {Login} | Пароль: {MaskedPassword} | Подтверждение: {MaskedConfirm}",
                login, maskedPwd, maskedConfirm);
        }

        private static void LogUnsuccessful(string login, string password, string confirmPassword, string error)
        {
            string maskedPwd = MaskPassword(password);
            string maskedConfirm = MaskPassword(confirmPassword);
            Log.Warning("Неуспешная регистрация | Логин: {Login} | Пароль: {MaskedPassword} | Подтверждение: {MaskedConfirm} | Ошибка: {Error}",
                login, maskedPwd, maskedConfirm, error);
        }
    }
}