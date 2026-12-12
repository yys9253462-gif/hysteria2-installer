"""从实际安装脚本提取独立工具，避免各用例依赖写文件的具体命令。"""


def generated_tool(source, filename):
    tag = {'do_upgrade.sh': 'EOUG', 'toggle_warp.sh': 'EOTW'}[filename]
    opener = f"<<'{tag}'\n"
    if source.count(opener) != 1:
        raise AssertionError(f'{filename} 模板缺失或重复')
    body, end, _ = source.split(opener, 1)[1].partition(f'\n{tag}\n')
    if not end or not body.startswith('#!/usr/bin/env bash\n'):
        raise AssertionError(f'{filename} 模板不完整')
    return body
