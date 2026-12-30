# TLSProbe
Скрипт, позволяющий проверить как отвечает домена или ip с HTTP/S при отправке на него handshake в виде .bin дампа

#Использование tlsprobe:

  -bin value
        файл с ClientHello (можно несколько, через запятую или повторять флаг)
  -c int
        сколько целей проверять параллельно (default 4)
  -hex
        показывать первые байты ответа
  -ip value
        IP или host[:port] (можно несколько)
  -port int
        порт по умолчанию, если у цели он не указан (default 443)
  -read duration
        сколько ждать ответ после отправки hello (default 3s)
  -timeout duration
        таймаут подключения (SYN) (default 3s)
