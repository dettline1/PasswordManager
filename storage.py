"""
Модуль для работы с хранилищем паролей.
Управляет файлом vault.json и операциями с зашифрованными данными.
"""

import json
import os
from typing import Dict, Optional, List
from crypto import PasswordCrypto


class VaultStorage:
    """Класс для управления хранилищем паролей."""
    
    VAULT_FILE = "vault.json"
    MASTER_HASH_FILE = ".master_hash"
    LOCK_FILE = ".vault_lock"
    MAX_ATTEMPTS = 3
    
    def __init__(self):
        """Инициализация хранилища."""
        self._ensure_files_exist()
    
    def _ensure_files_exist(self):
        """Создает файлы хранилища, если они не существуют."""
        if not os.path.exists(self.VAULT_FILE):
            with open(self.VAULT_FILE, 'w', encoding='utf-8') as f:
                json.dump({}, f)
    
    def is_locked(self) -> bool:
        """
        Проверяет, заблокировано ли хранилище.
        
        Returns:
            True если хранилище заблокировано
        """
        return os.path.exists(self.LOCK_FILE)
    
    def lock_vault(self):
        """Блокирует хранилище."""
        with open(self.LOCK_FILE, 'w', encoding='utf-8') as f:
            f.write("locked")
    
    def unlock_vault(self):
        """Разблокирует хранилище."""
        if os.path.exists(self.LOCK_FILE):
            os.remove(self.LOCK_FILE)
    
    def is_first_run(self) -> bool:
        """
        Проверяет, первый ли это запуск (нет мастер-пароля).
        
        Returns:
            True если это первый запуск
        """
        return not os.path.exists(self.MASTER_HASH_FILE)
    
    def save_master_hash(self, master_hash: str):
        """
        Сохраняет хэш мастер-пароля.
        
        Args:
            master_hash: Хэш мастер-пароля
        """
        with open(self.MASTER_HASH_FILE, 'w', encoding='utf-8') as f:
            f.write(master_hash)
    
    def verify_master_password(self, master_password: str) -> bool:
        """
        Проверяет мастер-пароль.
        
        Args:
            master_password: Мастер-пароль для проверки
            
        Returns:
            True если пароль верный
        """
        if self.is_first_run():
            return True
        
        with open(self.MASTER_HASH_FILE, 'r', encoding='utf-8') as f:
            stored_hash = f.read().strip()
        
        current_hash = PasswordCrypto.hash_master_password(master_password)
        return current_hash == stored_hash
    
    def load_vault(self) -> Dict:
        """
        Загружает зашифрованные данные из хранилища.
        
        Returns:
            Словарь с зашифрованными данными
        """
        with open(self.VAULT_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    
    def save_vault(self, data: Dict):
        """
        Сохраняет зашифрованные данные в хранилище.
        
        Args:
            data: Словарь с зашифрованными данными
        """
        with open(self.VAULT_FILE, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    
    def add_entry(self, crypto: PasswordCrypto, site: str, username: str, password: str):
        """
        Добавляет новую запись в хранилище.
        
        Args:
            crypto: Экземпляр PasswordCrypto для шифрования
            site: Название сайта
            username: Имя пользователя
            password: Пароль
        """
        vault = self.load_vault()
        
        # Шифруем данные
        encrypted_entry = {
            'username': crypto.encrypt(username),
            'password': crypto.encrypt(password)
        }
        
        vault[site] = encrypted_entry
        self.save_vault(vault)
    
    def get_entry(self, crypto: PasswordCrypto, site: str) -> Optional[Dict[str, str]]:
        """
        Получает запись из хранилища.
        
        Args:
            crypto: Экземпляр PasswordCrypto для дешифрования
            site: Название сайта
            
        Returns:
            Словарь с расшифрованными данными или None
        """
        vault = self.load_vault()
        
        if site not in vault:
            return None
        
        encrypted_entry = vault[site]
        
        # Дешифруем данные
        decrypted_entry = {
            'username': crypto.decrypt(encrypted_entry['username']),
            'password': crypto.decrypt(encrypted_entry['password'])
        }
        
        return decrypted_entry
    
    def delete_entry(self, site: str) -> bool:
        """
        Удаляет запись из хранилища.
        
        Args:
            site: Название сайта
            
        Returns:
            True если запись была удалена
        """
        vault = self.load_vault()
        
        if site not in vault:
            return False
        
        del vault[site]
        self.save_vault(vault)
        return True
    
    def list_sites(self) -> List[str]:
        """
        Возвращает список всех сайтов в хранилище.
        
        Returns:
            Список названий сайтов
        """
        vault = self.load_vault()
        return sorted(vault.keys())

