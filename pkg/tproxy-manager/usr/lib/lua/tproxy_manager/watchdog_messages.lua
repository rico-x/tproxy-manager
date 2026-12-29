-- The Watchdog log and the subscription script speak Russian; LuCI has to recognise
-- some of these texts. They are kept here because LuCI files hold English only.

local M = {}

-- Russian text of the subscription script -> its key in the LuCI catalog.
local SUBSCRIPTION_MESSAGES = {
  ["ответ подписки превышает лимит размера загрузки"] = "subscription response exceeds the download size limit",
  ["ответ подписки превышает лимит размера"] = "subscription response exceeds the size limit",
  ["распакованный ответ подписки превышает лимит размера"] = "decompressed subscription response exceeds the size limit",
  ["не удалось распаковать ответ подписки"] = "subscription response could not be decompressed",
  ["ответ подписки повреждён: неверный gzip"] = "subscription response is not a valid gzip stream",
  ["не удалось создать рабочий каталог для загрузки"] = "could not create a private working directory for the download",
  ["не удалось создать временный файл для загрузки"] = "could not create a private temp file for the download",
  ["ссылка подписки не найдена"] = "subscription link not found",
  ["не удалось подготовить выключение захвата"] = "could not stage the capture shutdown",
  ["не удалось сохранить выключение захвата"] = "could not save the capture shutdown",
  ["захват остался отмечен включённым"] = "the capture is still marked enabled",
  ["служба захвата не запустилась"] = "capture service did not start",
  ["захват запущен, но не удалось сохранить признак включения"] = "capture started but the enabled flag could not be saved",
  ["не удалось получить случайные данные для токена захвата"] = "unable to read enough randomness for a secure capture token",
  ["не удалось подготовить настройки захвата"] = "could not stage the capture settings",
  ["не удалось сохранить настройки захвата"] = "could not save the capture settings",
  ["для службы захвата нужен nixio"] = "nixio is required for raw capture service",
  ["watchdog занят другой операцией"] = "watchdog is busy with another operation",
  ["подписка не найдена"] = "subscription not found",
  ["не удалось прочитать базу подписок"] = "the subscription database could not be read",
  ["база подписок повреждена, ничего не изменено"] = "the subscription database is damaged, nothing was changed",
  ["не удалось прочитать список ссылок, ничего не изменено"] = "the link list could not be read, nothing was changed",
  ["подписки JSON x-ui пока не поддерживаются"] = "JSON x-ui subscriptions are not supported yet",
  ["неподдерживаемый тип подписки"] = "unsupported subscription type",
  ["URL подписки пуст"] = "subscription URL is empty",
  ["не удалось обработать URL подписки"] = "could not process the subscription URL",
  ["ответ не содержит валидных proxy-ссылок"] = "the response has no valid proxy links",
  ["URL подписки должен начинаться с http://, https:// или happ://"] = "the subscription URL must start with http://, https:// or happ://",
}

-- The message in the language of the page. Messages that older versions stored in
-- English are catalog keys themselves; an unknown text is shown as it is.
function M.subscription(text, _)
  local detail = text:match("^не удалось расшифровать ссылку Happ %((.*)%)$")
  if detail then return _("could not decrypt the Happ link") .. " (" .. detail .. ")" end
  local key = SUBSCRIPTION_MESSAGES[text] or text
  -- An empty key would return the header of the catalog.
  return key ~= "" and _(key) or ""
end

-- The line written on every tick; "check start" is what older versions wrote.
function M.is_heartbeat(line)
  return line:find("проверка: proxy=", 1, true) ~= nil or line:find("check start: proxy=", 1, true) ~= nil
end

return M
