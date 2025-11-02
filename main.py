"""
Безопасный менеджер паролей с консольным интерфейсом.
Использует шифрование Fernet (AES-256) для защиты данных.
"""

import sys
import getpass
import string
import secrets
from colorama import Fore, Back, Style, init
from crypto import PasswordCrypto
from storage import VaultStorage


# Инициализация colorama для Windows
init(autoreset=True)


class PasswordManager:
    """Главный класс менеджера паролей."""
    
    def __init__(self):
        """Инициализация менеджера паролей."""
        self.storage = VaultStorage()
        self.crypto = None
        self.master_password = None
    
    def print_banner(self):
        """Выводит приветственный баннер."""
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"{Fore.CYAN}🔐  БЕЗОПАСНЫЙ МЕНЕДЖЕР ПАРОЛЕЙ  🔐")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n")
    
    def print_success(self, message: str):
        """Выводит сообщение об успехе."""
        print(f"{Fore.GREEN}✓ {message}{Style.RESET_ALL}")
    
    def print_error(self, message: str):
        """Выводит сообщение об ошибке."""
        print(f"{Fore.RED}✗ {message}{Style.RESET_ALL}")
    
    def print_info(self, message: str):
        """Выводит информационное сообщение."""
        print(f"{Fore.YELLOW}ℹ {message}{Style.RESET_ALL}")
    
    def print_warning(self, message: str):
        """Выводит предупреждение."""
        print(f"{Fore.MAGENTA}⚠ {message}{Style.RESET_ALL}")
    
    def authenticate(self) -> bool:
        """
        Аутентификация пользователя с мастер-паролем.
        
        Returns:
            True если аутентификация успешна
        """
        # Проверка блокировки
        if self.storage.is_locked():
            self.print_error("Хранилище заблокировано из-за множественных неудачных попыток входа!")
            self.print_info("Удалите файл .vault_lock для разблокировки.")
            return False
        
        # Первый запуск
        if self.storage.is_first_run():
            self.print_info("Первый запуск! Создайте мастер-пароль.")
            while True:
                password = getpass.getpass(f"{Fore.CYAN}Введите мастер-пароль: {Style.RESET_ALL}")
                password_confirm = getpass.getpass(f"{Fore.CYAN}Подтвердите мастер-пароль: {Style.RESET_ALL}")
                
                if password != password_confirm:
                    self.print_error("Пароли не совпадают! Попробуйте снова.")
                    continue
                
                if len(password) < 8:
                    self.print_error("Мастер-пароль должен содержать минимум 8 символов!")
                    continue
                
                self.master_password = password
                master_hash = PasswordCrypto.hash_master_password(password)
                self.storage.save_master_hash(master_hash)
                self.crypto = PasswordCrypto(password)
                self.print_success("Мастер-пароль успешно создан!")
                return True
        
        # Существующий мастер-пароль
        attempts = 0
        max_attempts = VaultStorage.MAX_ATTEMPTS
        
        while attempts < max_attempts:
            password = getpass.getpass(f"{Fore.CYAN}Введите мастер-пароль: {Style.RESET_ALL}")
            
            if self.storage.verify_master_password(password):
                self.master_password = password
                self.crypto = PasswordCrypto(password)
                self.print_success("Аутентификация успешна!")
                return True
            
            attempts += 1
            remaining = max_attempts - attempts
            
            if remaining > 0:
                self.print_error(f"Неверный мастер-пароль! Осталось попыток: {remaining}")
            else:
                self.print_error("Превышено максимальное количество попыток!")
                self.storage.lock_vault()
                self.print_warning("Хранилище заблокировано!")
                return False
        
        return False
    
    def generate_password(self, length: int = 16, 
                         use_uppercase: bool = True,
                         use_lowercase: bool = True,
                         use_digits: bool = True,
                         use_special: bool = True) -> str:
        """
        Генерирует надежный случайный пароль.
        
        Args:
            length: Длина пароля
            use_uppercase: Использовать заглавные буквы
            use_lowercase: Использовать строчные буквы
            use_digits: Использовать цифры
            use_special: Использовать специальные символы
            
        Returns:
            Сгенерированный пароль
        """
        characters = ''
        
        if use_uppercase:
            characters += string.ascii_uppercase
        if use_lowercase:
            characters += string.ascii_lowercase
        if use_digits:
            characters += string.digits
        if use_special:
            characters += string.punctuation
        
        if not characters:
            characters = string.ascii_letters + string.digits
        
        # Используем secrets для криптографически безопасной генерации
        password = ''.join(secrets.choice(characters) for _ in range(length))
        return password
    
    def cmd_add(self):
        """Команда добавления нового пароля."""
        print(f"\n{Fore.CYAN}{'─'*60}")
        print(f"{Fore.CYAN}Добавление новой записи{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─'*60}\n")
        
        site = input(f"{Fore.YELLOW}Название сайта/сервиса: {Style.RESET_ALL}").strip()
        if not site:
            self.print_error("Название сайта не может быть пустым!")
            return
        
        username = input(f"{Fore.YELLOW}Логин/Email: {Style.RESET_ALL}").strip()
        if not username:
            self.print_error("Логин не может быть пустым!")
            return
        
        # Предложение генерации пароля
        generate = input(f"{Fore.YELLOW}Сгенерировать надежный пароль? (y/n): {Style.RESET_ALL}").strip().lower()
        
        if generate == 'y':
            try:
                length = input(f"{Fore.YELLOW}Длина пароля (по умолчанию 16): {Style.RESET_ALL}").strip()
                length = int(length) if length else 16
                if length < 8:
                    self.print_warning("Рекомендуется использовать пароль длиной минимум 8 символов.")
                    length = 8
                
                password = self.generate_password(length)
                print(f"{Fore.GREEN}Сгенерированный пароль: {Fore.WHITE}{Back.BLACK}{password}{Style.RESET_ALL}")
                
                confirm = input(f"{Fore.YELLOW}Использовать этот пароль? (y/n): {Style.RESET_ALL}").strip().lower()
                if confirm != 'y':
                    password = getpass.getpass(f"{Fore.YELLOW}Введите пароль: {Style.RESET_ALL}")
            except ValueError:
                self.print_error("Неверная длина пароля!")
                return
        else:
            password = getpass.getpass(f"{Fore.YELLOW}Введите пароль: {Style.RESET_ALL}")
        
        if not password:
            self.print_error("Пароль не может быть пустым!")
            return
        
        try:
            self.storage.add_entry(self.crypto, site, username, password)
            self.print_success(f"Запись для '{site}' успешно добавлена!")
        except Exception as e:
            self.print_error(f"Ошибка при добавлении записи: {e}")
    
    def cmd_get(self):
        """Команда получения пароля."""
        print(f"\n{Fore.CYAN}{'─'*60}")
        print(f"{Fore.CYAN}Получение пароля{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─'*60}\n")
        
        site = input(f"{Fore.YELLOW}Название сайта/сервиса: {Style.RESET_ALL}").strip()
        if not site:
            self.print_error("Название сайта не может быть пустым!")
            return
        
        try:
            entry = self.storage.get_entry(self.crypto, site)
            
            if entry is None:
                self.print_error(f"Запись для '{site}' не найдена!")
                return
            
            print(f"\n{Fore.GREEN}{'─'*60}")
            print(f"{Fore.GREEN}Информация для: {Fore.WHITE}{site}{Style.RESET_ALL}")
            print(f"{Fore.GREEN}{'─'*60}")
            print(f"{Fore.CYAN}Логин:   {Fore.WHITE}{entry['username']}{Style.RESET_ALL}")
            print(f"{Fore.CYAN}Пароль:  {Fore.WHITE}{Back.BLACK}{entry['password']}{Style.RESET_ALL}")
            print(f"{Fore.GREEN}{'─'*60}\n")
            
        except Exception as e:
            self.print_error(f"Ошибка при получении записи: {e}")
    
    def cmd_delete(self):
        """Команда удаления записи."""
        print(f"\n{Fore.CYAN}{'─'*60}")
        print(f"{Fore.CYAN}Удаление записи{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─'*60}\n")
        
        site = input(f"{Fore.YELLOW}Название сайта/сервиса: {Style.RESET_ALL}").strip()
        if not site:
            self.print_error("Название сайта не может быть пустым!")
            return
        
        confirm = input(f"{Fore.RED}Вы уверены, что хотите удалить '{site}'? (y/n): {Style.RESET_ALL}").strip().lower()
        if confirm != 'y':
            self.print_info("Удаление отменено.")
            return
        
        try:
            if self.storage.delete_entry(site):
                self.print_success(f"Запись для '{site}' успешно удалена!")
            else:
                self.print_error(f"Запись для '{site}' не найдена!")
        except Exception as e:
            self.print_error(f"Ошибка при удалении записи: {e}")
    
    def cmd_list(self):
        """Команда вывода списка всех сайтов."""
        print(f"\n{Fore.CYAN}{'─'*60}")
        print(f"{Fore.CYAN}Список сохраненных сайтов{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─'*60}\n")
        
        try:
            sites = self.storage.list_sites()
            
            if not sites:
                self.print_info("Хранилище пусто. Добавьте первую запись командой 'add'.")
                return
            
            for i, site in enumerate(sites, 1):
                print(f"{Fore.GREEN}{i:3d}. {Fore.WHITE}{site}{Style.RESET_ALL}")
            
            print(f"\n{Fore.CYAN}Всего записей: {len(sites)}{Style.RESET_ALL}\n")
            
        except Exception as e:
            self.print_error(f"Ошибка при получении списка: {e}")
    
    def cmd_generate(self):
        """Команда генерации надежного пароля."""
        print(f"\n{Fore.CYAN}{'─'*60}")
        print(f"{Fore.CYAN}Генератор надежных паролей{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─'*60}\n")
        
        try:
            length_input = input(f"{Fore.YELLOW}Длина пароля (по умолчанию 16): {Style.RESET_ALL}").strip()
            length = int(length_input) if length_input else 16
            
            if length < 8:
                self.print_warning("Рекомендуется использовать пароль длиной минимум 8 символов.")
                length = 8
            
            password = self.generate_password(length)
            print(f"\n{Fore.GREEN}Сгенерированный пароль:{Style.RESET_ALL}")
            print(f"{Fore.WHITE}{Back.BLACK}{password}{Style.RESET_ALL}\n")
            
        except ValueError:
            self.print_error("Неверная длина пароля!")
    
    def show_help(self):
        """Выводит справку по командам."""
        print(f"\n{Fore.CYAN}{'─'*60}")
        print(f"{Fore.CYAN}Доступные команды:{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─'*60}\n")
        print(f"{Fore.GREEN}add       {Fore.WHITE}- Добавить новый пароль{Style.RESET_ALL}")
        print(f"{Fore.GREEN}get       {Fore.WHITE}- Получить пароль по названию сайта{Style.RESET_ALL}")
        print(f"{Fore.GREEN}delete    {Fore.WHITE}- Удалить запись{Style.RESET_ALL}")
        print(f"{Fore.GREEN}list      {Fore.WHITE}- Показать все сайты{Style.RESET_ALL}")
        print(f"{Fore.GREEN}generate  {Fore.WHITE}- Сгенерировать надежный пароль{Style.RESET_ALL}")
        print(f"{Fore.GREEN}help      {Fore.WHITE}- Показать эту справку{Style.RESET_ALL}")
        print(f"{Fore.GREEN}exit/quit {Fore.WHITE}- Выйти из программы{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─'*60}\n")
    
    def run(self):
        """Главный цикл программы."""
        self.print_banner()
        
        # Аутентификация
        if not self.authenticate():
            sys.exit(1)
        
        # Показываем справку при первом запуске
        self.show_help()
        
        # Главный цикл
        while True:
            try:
                command = input(f"\n{Fore.CYAN}Команда > {Style.RESET_ALL}").strip().lower()
                
                if command in ['exit', 'quit', 'q']:
                    print(f"\n{Fore.CYAN}До свидания! 👋{Style.RESET_ALL}\n")
                    break
                
                elif command == 'add':
                    self.cmd_add()
                
                elif command == 'get':
                    self.cmd_get()
                
                elif command == 'delete':
                    self.cmd_delete()
                
                elif command == 'list':
                    self.cmd_list()
                
                elif command == 'generate':
                    self.cmd_generate()
                
                elif command == 'help':
                    self.show_help()
                
                elif command == '':
                    continue
                
                else:
                    self.print_error(f"Неизвестная команда: '{command}'")
                    self.print_info("Введите 'help' для списка доступных команд.")
            
            except KeyboardInterrupt:
                print(f"\n\n{Fore.CYAN}До свидания! 👋{Style.RESET_ALL}\n")
                break
            
            except Exception as e:
                self.print_error(f"Произошла ошибка: {e}")


def main():
    """Точка входа в программу."""
    try:
        manager = PasswordManager()
        manager.run()
    except KeyboardInterrupt:
        print(f"\n\n{Fore.CYAN}Программа прервана пользователем.{Style.RESET_ALL}\n")
        sys.exit(0)
    except Exception as e:
        print(f"\n{Fore.RED}Критическая ошибка: {e}{Style.RESET_ALL}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()

