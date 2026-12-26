# Adguard Whitelist
收集各大规则中的白名单规则，使用GitHub Actions每8小时自动更新，确保规则最新。

## 说明
1. 定时从上游各规则源获取更新，合并去重。
2. 此项目仅包含白名单规则，**不包含拦截规则**。
3. 本项目仅对上游规则进行合并、去重，**不做任何修改**。如发现某些广告因上游白名单过宽而漏网，可在本地自定义规则中添加拦截规则（例如 `||www.example.com^$important`） ，并向上游规则源反馈。

## 订阅链接

[原始链接](https://raw.githubusercontent.com/UltramanTigaMultiType/AdGuard-whitelist/refs/heads/whitelist/whitelist.txt)

[加速链接1](https://gh-proxy.org/https://raw.githubusercontent.com/UltramanTigaMultiType/AdGuard-whitelist/refs/heads/whitelist/whitelist.txt)

[加速链接2](https://fastgit.cc/https://raw.githubusercontent.com/UltramanTigaMultiType/AdGuard-whitelist/refs/heads/whitelist/whitelist.txt)

## 上游规则源
1. 感谢各位广告过滤规则维护大佬们的辛苦付出。
2. 感谢[217heidai](https://github.com/217heidai/adblockfilters)提供大量规则合并后文件。
3. 感谢[8680/GOODBYEADS](https://raw.githubusercontent.com/8680/GOODBYEADS/master/data/rules/allow.txt)提供白名单规则
4. 感谢[Wuming155](https://github.com/Wuming155/AdGuard-Rules/releases/latest/download/whitelist.txt)提供白名单规则