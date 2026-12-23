"""Private-chat callback adapter. The test transport replaces Telegram's sendMessage."""
import re


def prompt(number, ticket):
    return dict(protect_content=True,
        text=f'Магазин LastVN · Запрос № {number}\nСверьте номер на сайте. Подтверждайте только свой запрос. Срок — 2 минуты.',
        reply_markup={'inline_keyboard':[[
            {'text':label,'callback_data':f'store:{choice}:{ticket}'}
            for label,choice in [('Подтвердить','y'),('Отклонить','n')]]]})

def callback(decide, query):
    message=query.get('message',{})
    chat=message.get('chat',{})
    uid=query.get('from',{}).get('id')
    match=re.fullmatch(r'store:([yn]):([a-zA-Z0-9_-]{32})',query.get('data',''))
    if not match or type(uid) is not int or uid<=0 or chat.get('type')!='private' or chat.get('id')!=uid:
        return False
    return decide(uid,match[2],match[1]=='y')


def start_link(claim, message):
    """Handle a one-time deep link only from a trusted Telegram update."""
    chat = message.get('chat', {})
    uid = message.get('from', {}).get('id')
    match = re.fullmatch(r'/start shoplink_([a-zA-Z0-9_-]{32})', message.get('text',''))
    if not match or type(uid) is not int or uid <= 0 or chat.get('type') != 'private' or chat.get('id') != uid:
        return False
    return claim(uid, match[1])
