"""
Модуль шифрования для менеджера паролей.
Использует Fernet (AES-256) для шифрования данных.
"""

import hashlib
import base64
from cryptography.fernet import Fernet


class PasswordCrypto:
    """Класс для шифрования и дешифрования паролей."""
    
    def __init__(self, master_password: str):
        """
        Инициализация криптографии с мастер-паролем.
        
        Args:
            master_password: Мастер-пароль для генерации ключа шифрования
        """
        self.key = self._derive_key(master_password)
        self.fernet = Fernet(self.key)
    
    @staticmethod
    def _derive_key(master_password: str) -> bytes:
        """
        Генерирует ключ шифрования из мастер-пароля используя SHA-256.
        
        Args:
            master_password: Мастер-пароль
            
        Returns:
            Ключ шифрования в формате base64
        """
        # Хэшируем мастер-пароль с помощью SHA-256
        password_hash = hashlib.sha256(master_password.encode()).digest()
        # Конвертируем в формат, подходящий для Fernet (base64)
        key = base64.urlsafe_b64encode(password_hash)
        return key
    
    @staticmethod
    def hash_master_password(master_password: str) -> str:
        """
        Хэширует мастер-пароль для безопасного хранения.
        
        Args:
            master_password: Мастер-пароль
            
        Returns:
            Хэш мастер-пароля в hex формате
        """
        return hashlib.sha256(master_password.encode()).hexdigest()
    
    def encrypt(self, data: str) -> str:
        """
        Шифрует данные.
        
        Args:
            data: Данные для шифрования
            
        Returns:
            Зашифрованные данные в виде строки
        """
        encrypted_data = self.fernet.encrypt(data.encode())
        return encrypted_data.decode()
    
    def decrypt(self, encrypted_data: str) -> str:
        """
        Дешифрует данные.
        
        Args:
            encrypted_data: Зашифрованные данные
            
        Returns:
            Расшифрованные данные
        """
        decrypted_data = self.fernet.decrypt(encrypted_data.encode())
        return decrypted_data.decode()

