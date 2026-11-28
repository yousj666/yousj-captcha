#!/bin/bash
# Yousj CAPTCHA 守护脚本：进程退出 3 秒后自动拉起。由 crontab @reboot 启动。
cd /opt/yousj-captcha || exit 1
while true; do
  python3 app.py >> /opt/yousj-captcha/app.log 2>&1
  sleep 3
done
