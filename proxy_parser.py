import aiohttp
import asyncio
from typing import List
import re
import socket
import logging

logger = logging.getLogger(__name__)


class ProxyValidator:
    """Валидатор для проверки прокси на валидность"""
    
    SOCKS4_REGEX = r'^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d{1,5})$'
    SOCKS5_REGEX = r'^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d{1,5})$'
    HTTP_REGEX = r'^(https?://)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d{1,5})$'
    
    @staticmethod
    def validate_ip(ip: str) -> bool:
        """Проверяет валидность IP адреса"""
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(part) <= 255 for part in parts)
        except ValueError:
            return False
    
    @staticmethod
    def validate_port(port: str) -> bool:
        """Проверяет валидность порта"""
        try:
            port_num = int(port)
            return 1 <= port_num <= 65535
        except ValueError:
            return False
    
    @staticmethod
    def validate_socks4(proxy: str) -> bool:
        """Проверяет формат SOCKS4 прокси"""
        match = re.match(ProxyValidator.SOCKS4_REGEX, proxy.strip())
        if not match:
            return False
        ip, port = match.groups()
        return ProxyValidator.validate_ip(ip) and ProxyValidator.validate_port(port)
    
    @staticmethod
    def validate_socks5(proxy: str) -> bool:
        """Проверяет формат SOCKS5 прокси"""
        match = re.match(ProxyValidator.SOCKS5_REGEX, proxy.strip())
        if not match:
            return False
        ip, port = match.groups()
        return ProxyValidator.validate_ip(ip) and ProxyValidator.validate_port(port)
    
    @staticmethod
    def validate_http(proxy: str) -> bool:
        """Проверяет формат HTTP/HTTPS прокси"""
        match = re.match(ProxyValidator.HTTP_REGEX, proxy.strip())
        if not match:
            return False
        groups = match.groups()
        ip = groups[1]
        port = groups[2]
        return ProxyValidator.validate_ip(ip) and ProxyValidator.validate_port(port)
    
    @staticmethod
    async def check_proxy_alive(proxy: str, proxy_type: str = 'http', timeout: int = 8) -> bool:
        """Проверяет доступность прокси"""
        try:
            if proxy_type == 'http' or proxy_type == 'https':
                proxy_url = f'http://{proxy}' if not proxy.startswith('http') else proxy
                try:
                    async with aiohttp.ClientSession() as session:
                        async with session.get(
                            'https://ifconfig.me',
                            proxy=proxy_url,
                            timeout=aiohttp.ClientTimeout(total=timeout),
                            ssl=False
                        ) as resp:
                            return resp.status == 200
                except asyncio.TimeoutError:
                    logger.debug(f"⏱️ Таймаут для {proxy}")
                    return False
                except Exception as e:
                    logger.debug(f"❌ HTTP проверка {proxy}: {type(e).__name__}")
                    return False
                    
            elif proxy_type in ['socks4', 'socks5']:
                ip, port = proxy.split(':')
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                try:
                    result = sock.connect_ex((ip, int(port))) == 0
                    sock.close()
                    return result
                except Exception as e:
                    logger.debug(f"❌ Socket проверка {proxy}: {e}")
                    sock.close()
                    return False
        except Exception as e:
            logger.error(f"Ошибка при проверке прокси {proxy}: {e}")
            return False


class ProxyParser:
    """Парсер для получения прокси из различных источников"""
    
    # Множество источников для надёжности
    SOURCES = {
        'socks4': [
            'https://raw.githubusercontent.com/clarketm/proxy-list/master/socks4.txt',
            'https://www.proxy-list.download/api/v1/get?type=socks4',
            'https://api.proxyscrape.com/v2/?request=get&protocol=socks4&format=textplain',
        ],
        'socks5': [
            'https://raw.githubusercontent.com/clarketm/proxy-list/master/socks5.txt',
            'https://www.proxy-list.download/api/v1/get?type=socks5',
            'https://api.proxyscrape.com/v2/?request=get&protocol=socks5&format=textplain',
        ],
        'http': [
            'https://raw.githubusercontent.com/clarketm/proxy-list/master/http.txt',
            'https://www.proxy-list.download/api/v1/get?type=http',
            'https://api.proxyscrape.com/v2/?request=get&protocol=http&format=textplain',
            'https://free-proxy-list.net/',
        ],
        'https': [
            'https://raw.githubusercontent.com/clarketm/proxy-list/master/https.txt',
            'https://www.proxy-list.download/api/v1/get?type=https',
            'https://api.proxyscrape.com/v2/?request=get&protocol=https&format=textplain',
        ],
    }
    
    @staticmethod
    async def fetch_proxies(proxy_type: str, validate: bool = True) -> List[str]:
        """Получает прокси определённого типа из источников"""
        proxies = []
        proxy_type_lower = proxy_type.lower()
        
        sources = ProxyParser.SOURCES.get(proxy_type_lower, [])
        logger.info(f"🔍 Ищу {proxy_type} прокси из {len(sources)} источников")
        
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        
        for idx, source in enumerate(sources, 1):
            try:
                logger.debug(f"📡 Попытка {idx}/{len(sources)}: {source[:50]}...")
                
                async with aiohttp.ClientSession() as session:
                    async with session.get(
                        source, 
                        timeout=aiohttp.ClientTimeout(total=15),
                        ssl=False,
                        headers=headers
                    ) as resp:
                        if resp.status == 200:
                            text = await resp.text()
                            logger.debug(f"📥 Получен ответ ({len(text)} байт)")
                            
                            # Парсим прокси из ответа
                            found_proxies = re.findall(
                                r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{1,5}', 
                                text
                            )
                            logger.info(f"✅ Найдено {len(found_proxies)} прокси с источника {idx}")
                            proxies.extend(found_proxies)
                            
                            # Если нашли достаточно, можем остановиться
                            if len(proxies) > 100:
                                logger.info(f"📊 Достаточно прокси ({len(proxies)}), дальше не ищем")
                                break
                        else:
                            logger.warning(f"⚠️  Статус {resp.status} от источника {idx}")
            except asyncio.TimeoutError:
                logger.warning(f"⏱️ Таймаут при получении с источника {idx}")
            except Exception as e:
                logger.warning(f"❌ Ошибка при получении с источника {idx}: {type(e).__name__}: {str(e)[:100]}")
                continue
            
            # Небольшая задержка между запросами
            await asyncio.sleep(0.5)
        
        logger.info(f"📊 Всего получено {len(proxies)} прокси (с дубликатами)")
        
        # Удаляем дубликаты
        proxies = list(set(proxies))
        logger.info(f"🔄 После удаления дубликатов: {len(proxies)} прокси")
        
        # Валидируем прокси
        if validate:
            validator = ProxyValidator()
            original_count = len(proxies)
            
            if proxy_type_lower == 'socks4':
                proxies = [p for p in proxies if validator.validate_socks4(p)]
            elif proxy_type_lower == 'socks5':
                proxies = [p for p in proxies if validator.validate_socks5(p)]
            elif proxy_type_lower in ['http', 'https']:
                proxies = [p for p in proxies if validator.validate_http(p)]
            
            logger.info(f"✅ Прошло валидацию: {len(proxies)}/{original_count}")
        
        return proxies
    
    @staticmethod
    async def fetch_and_check_proxies(proxy_type: str, max_count: int = 50) -> List[str]:
        """Получает и проверяет живые прокси"""
        logger.info(f"🚀 Начинаю поиск живых {proxy_type} прокси (максимум {max_count})")
        
        proxies = await ProxyParser.fetch_proxies(proxy_type, validate=True)
        
        if not proxies:
            logger.error(f"❌ Не найдено валидных прокси типа {proxy_type}")
            return []
        
        check_count = min(len(proxies), max_count * 3)
        proxies_to_check = proxies[:check_count]
        logger.info(f"🧪 Проверяю {len(proxies_to_check)} прокси на доступность...")
        
        semaphore = asyncio.Semaphore(15)  # Увеличено с 10 до 15
        
        async def check_with_semaphore(proxy):
            async with semaphore:
                return await ProxyValidator.check_proxy_alive(proxy, proxy_type.lower(), timeout=6)
        
        tasks = [check_with_semaphore(p) for p in proxies_to_check]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        alive_proxies = [
            p for p, result in zip(proxies_to_check, results) 
            if isinstance(result, bool) and result
        ]
        
        logger.info(f"✅ Живых прокси найдено: {len(alive_proxies)}")
        
        return alive_proxies[:max_count]
