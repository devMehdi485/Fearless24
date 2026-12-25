"""What attacks look like: one table, read by detect.py.

Each entry: attack type, score, reason, what the text must contain at all, pattern.
  85 and more  stopped at once. Only for what no customer types by accident.
  60 to 84     opens an incident
  30 to 59     a hint. The Sentinel looks at it, nobody is stopped.

Patterns run on normalized text: lower case, single spaces, disguises undone. Each has to read hostile text in
linear time, and to leave alone people who write "dog & cat food" or 'the "red" one -- is it new?'.

The third column makes this fast: a text without any of these characters (or words, in a tuple) skips the pattern.
A pattern that starts with ^ is only tried at the start. If it has to read what comes before the attack, (?P<here>...)
marks where the attack begins.
"""
import re
from functools import lru_cache


def _any(words):
    return "(?:" + "|".join(words.split()) + ")"


# --- vocabulary -------------------------------------------------------------------------
# The event handlers browsers know. Any "on...=" would also match "online = cheaper".
EVENT = (r"on(?:error|load\w*|unload|click|dblclick|auxclick|contextmenu|focus\w*|blur|change|input|invalid|submit|reset|select\w*|toggle|before\w+|after\w+"
         r"|pointer\w+|mouse\w+|touch\w+|key\w+|drag\w*|drop|copy|cut|paste|scroll\w*|wheel|resize|animation\w+|transition\w+|play\w*|pause|canplay\w*"
         r"|ended|hashchange|message\w*|popstate|page\w+|show|start|begin|end|repeat|finish|bounce|cancel|close|search|storage|webkit\w+)")

# Programs whose names are no ordinary words.
TOOL = _any("""whoami ifconfig ipconfig netstat nslookup uname lsof lscpu lsblk lsmod crontab chmod chown chroot passwd adduser useradd usermod userdel sudo
    nohup strace ltrace gdb tcpdump nmap netcat ncat nc socat telnet wget curl lwp-(?:download|request) gunzip gzip bunzip2 bzip2 bzcat unxz xzcat zcat zstdcat
    bsdtar bsdcat xargs [gmn]?awk [efz]grep busybox xxd hexdump base(?:32|64) md5sum printenv systemctl journalctl dmesg lastlog lastlogin lastcomm htop mtr mkfifo
    mknod insmod modprobe iptables setcap pkexec visudo sshpass scp sftp docker podman kubectl ansible(?:-[a-z]+)? chef-[a-z]+ cscli aptitude apt-get dpkg yum dnf
    cpulimit ionice taskset stdbuf unshare nsenter flock certutil rundll32 regsvr32 mshta bitsadmin wmic schtasks tasklist taskkill systeminfo powershell pwsh
    [cw]script icacls takeown vssadmin bcdboot bcdedit ntdsutil csvde ldifde ds(?:add|get|mod|move|query|rm) diskshadow cmstp msiexec nltest regedit esentutl findstr""")
# Of these, the ones nobody mentions in a sentence.
SURE = _any("""whoami ifconfig ipconfig netstat nslookup uname lsof lscpu printenv dmesg lastlog lastlogin htop systeminfo tasklist cscli visudo adduser useradd usermod userdel
    certutil rundll32 regsvr32 mshta bitsadmin wmic vssadmin bcdboot bcdedit ntdsutil csvde ldifde ds(?:add|get|mod|move|query|rm) diskshadow""")
LANGUAGE = r"(?:python[\d.]*|perl|ruby|node|php\d*|lua|(?:ba|z|k|c|tc|da|a)?sh|java|gcc[\d.]*|c[89]9|clang|make)"
# Programs that are also English words, or too short to mean anything alone.
WORD = _any("""cat ls id env set find time watch sort head tail more less who last top kill fold comm alias printf echo print sleep ping dig host date df du ps cp mv rm dd tee
    vi vim nano tar zip unzip 7z\\w? tac rev nl od cut tr wc test source export eval exec pwd ss ip route arp mount touch ln mkdir stat file strings split paste bridge grep sed type dir del copy""")
PROGRAM = rf"(?:{TOOL}|{LANGUAGE}|{WORD})"
ARGUMENT = (r"\s+(?:--?[a-z][\w-]*(?=[\s=:,]|$)|https?:|/[\w.\[]|\.{1,2}/|~/|\$[\w{(]|<|>\s*[/&\w]|['\"][-/$]"
            r"|[\w.*-]{1,60}\.(?:txt|php|sh|py|pl|env|conf|cfg|ini|log|json|ya?ml|xml|gz|zst|tar|zip|exe|ps1|bak|sql|db)\b)")
AFTER = r"(?:;|\|\|?|&&?|\$\(|[<>]\()\s*"  # where a shell starts the next command

SQL_FUNCTION = _any("""ascii ord substr(?:ing)? mid char_length length concat(?:_ws)? group_concat cast convert char hex unhex md5 sha1 rand version database schema user current_user
    session_user system_user db_name schema_name sleep benchmark if iif ifnull nullif isnull coalesce exists strcmp make_set find_in_set json_\\w+ jsonb_\\w+ unistr starts_with
    encode decode ltrim rtrim trim sin pow floor count extractvalue updatexml xmltype pg_\\w+ load_file name_const instr lower upper locate reverse row_count""")
# Functions that run code, read files or open connections. The first ones are also words: "system (kitchen)".
RISKY_WORD = r"(?:system|exec|eval|assert|include|require|popen)"
RISKY = _any("""shell_exec passthru proc_open pcntl_exec create_function call_user_func(?:_array)? base64_decode gz(?:inflate|uncompress|decode) str_rot13 phpinfo unserialize
    file_(?:get|put)_contents p?fsockopen curl_(?:init|exec) get_defined_(?:vars|functions) getenv putenv ini_set move_uploaded_file readfile show_source highlight_file posix_\\w+""")
HARMLESS = _any("array_map print_r var_dump chr ord pack unpack printf sprintf strrev is_array strip_tags substr str_replace fopen filegroup fileowner implode explode preg_replace")
JS_CALL = r"(?:alert|prompt|confirm|eval|atob|btoa|settimeout|setinterval|importscripts|fetch|function)"
GADGET = r"(?:(?:clone|chained|constant|instantiate|invoker)transformer|(?:instantiate|prototypeclone|prototypeserialization)factory|(?:while|for)closure|lazymap|badattributevalueexpexception|templatesimpl)"
JAVA = (r"(?:java|javax\.(?:script|naming|management|el)|com\.(?:sun|opensymphony)|org\.(?:apache|springframework|codehaus|hibernate|omg|mozilla\.javascript)|ognl|sun\.misc)\.[a-z]\w+(?:\.\w+)*")
SYSTEM_FILE = r"(?:etc/(?:passwd|shadow|group|gshadow|sudoers|master\.passwd|sub[ug]id|issue|fstab|crontab|ssh/|nginx/|apache2/|httpd/|mysql/|my\.cnf|php)|proc/(?:self|version|cpuinfo|meminfo|interrupts|mounts|net|\d+)\b|sys/(?:class|kernel|devices)\b)"

# --- the table --------------------------------------------------------------------------
TABLE = [
    # SQL
    ("sqli", 95, "UNION SELECT", ("union",), r"(?<![a-z] )\bunion\b\s*(?:(?:all|distinct)\b\s*)?\(?\s*select\b(?=.{0,200}?(?:,|\bfrom\b|\bnull\b|\d|\*|'|@@|\())"),
    ("sqli", 95, "UNION SELECT", ("union",), r"\bunion\s*(?:(?:all|distinct)\b\s*)?\(?\s*select\s*(?:[\w.`]+\s*,|null\b|\*|\d|['\"(]|@@|\w+\()"),
    ("sqli", 62, "UNION SELECT", ("union",), r"\bunion\s+(?:all\s+|distinct\s+)?select\s+[\w.`]+\s+from\b"),
    ("sqli", 90, "UNION SELECT after a quote", ("union",), r"['\"]\s*\)*\s*union\s+(?:all\s+|distinct\s+)?select\b"),
    ("sqli", 88, "UNION SELECT, cut short", ("union",), r"^\W{0,5}union\s+(?:all\s+|distinct\s+)?select\W{0,5}$"),
    ("sqli", 92, "stacked SQL statement", ";", r";\s*(?:drop\s+(?:table|database|index|view|schema|user)|delete\s+from|insert\s+into|update\s+[\w.]+\s+set"
                                               r"|alter\s+(?:table|user|database)|create\s+(?:table|user|function|trigger|database)|truncate\s+table|truncate\s*[\[`\"]|exec(?:ute)?\s+\w|shutdown\b)"),
    ("sqli", 90, "always-true condition after a quote", "'\"", r"['\"]\s*\)*\s*(?:(?:or|and)\b|\|\||&&)\s*\(*\s*(?:\d+\s*==|(?:['\"]\w*['\"]|['\"]?\d+|\w+|(?==))\s*(?:=(?!=)\s*(?:$|[^\w\s]|\d|\w+\s*(?:$|[^\w\s]|(?:or|and|limit|order|union|group|having)\b))|(?:<>|<(?![a-z/!])=?|>=?)\s*['\"]?[\w(]|is\s+(?:not\s+)?null|like\s*['\"][^'\"]{0,40}%))"),
    ("sqli", 90, "always-true condition before a comment", "'\"", r"(?:'|(?<!\d)\")\s*\)*\s*(?:(?:or|and)\b|\|\||&&)\s*(?:not\s+)?(?:\d+|true|false)\s*(?:--|#|/\*|;)"),
    ("sqli", 88, "condition that borrows the site's own quote", "'\"", r"['\"]\s*\)*\s*(?:or\b|\|\|)\s*['\"]\s*\d*$|^['\"]\s*(?:[-=+*/^&|]|like|or|and)\s*['\"]$"),
    ("sqli", 90, "subquery after a quote", "'\"", r"['\"]\s*\)*\s*(?:\|\||&&|[-+*/=<>,]|(?:or|and|like|in)\b)\s*\(\s*select\b"),
    ("sqli", 90, "SQL function after a quote", "'\"", rf"['\"]\s*\)*\s*(?:(?:or|and)\b|\|\||&&|[-+*/=<>])\s*\(*\s*(?:not\s+)?{SQL_FUNCTION}\("),
    ("sqli", 88, "counting columns", ("order", "group"), r"(?:['\"]\s*\)*|^\s*-?\d+)\s*(?:order|group)\s+by\s+\d+"),
    ("sqli", 90, "database delay function", "(", r"\b(?:sleep|pg_sleep|randomblob|benchmark(?=\(\s*\d+\s*,))\(\s*['\"]?\d[^\s()]{0,20}\s*(?:$|[^\w\s)]|\)\s*(?:$|[^\w\s]|(?:and|or|from|limit)\b))"),
    ("sqli", 45, "database delay function", "(", r"\b(?:sleep|benchmark|pg_sleep)\s+\(\s*['\"]?\d"),
    ("sqli", 90, "database delay function", ("select",), r"\bselect\s+(?:pg_sleep\b|(?:sleep|benchmark)\s*\()"),
    ("sqli", 92, "SQL Server delay", ("waitfor",), r"\bwaitfor\s+delay\b"),
    ("sqli", 92, "SQL Server procedure", ("exec", "xp_", "sp_"), r"\bexec(?:ute)?\s+(?:master\s*\.|[sx]p_)|\b(?:xp_(?:cmdshell|dirtree|regread|fileexist)|sp_(?:executesql|oacreate|addextendedproc))\b"),
    ("sqli", 88, "SQL Server variable", "@", r"\bdeclare\s+@\w|\bexec(?:ute)?\s*\(\s*@"),
    ("sqli", 88, "EXECUTE IMMEDIATE", ("immediate",), r"\bexecute\s+immediate\s+['\"]"),
    ("sqli", 90, "database function that leaks data", "(", r"\b(?:extractvalue|updatexml|load_file|lo_import|lo_export|pg_read_file|pg_ls_dir|xmltype|name_const|procedure\s+analyse|(?:dbms|utl)_\w{2,30}\s*\.\s*\w+)\s*\("),
    ("sqli", 90, "writing a file from SQL", ("into",), r"\binto\s+(?:outfile|dumpfile)\b"),
    ("sqli", 88, "always-true condition", "=", r"\b(?:or|and)\s*\(*\s*(\d{1,9})\s*=\s*\1\b"),
    ("sqli", 88, "quote followed by a SQL comment", "'\"", r"^[^'\"\u241e]*(?P<here>'|(?<!\d)\")\s*\)*\s*(?:/\*(?!['\"])|(?:--(?!-)|#)(?:$|[\s+]|[^'\"]*$))"),
    ("sqli", 88, "comment only MySQL runs", ("/*!",), r"/\*!\d{0,6}\s*\w"),
    ("sqli", 86, "database schema table", ("information_schema", "sqlite_master", "pg_catalog"), r"\b(?:information_schema|sqlite_master|pg_catalog)\b"),
    ("sqli", 90, "JSON operator of a database", "}]", r"[}\]]\s*['\"]\s*(?:::\s*jsonb?\s*)?(?:<@|@>|->>?|#>>?|\?[|&]?|[<>=@])\s*(?:['\"({]|array\b|\d)"),
    ("sqli", 88, "JSON operator of a database", "'", r"'\s*(?:<@|@>|->>|#>>?|\?\||\?&)\s*'|'\s*[<>=]\s*'\$[.\[]"),
    ("sqli", 88, "type cast of a database", ":", r"(?:'\s*|^[\w.]{1,60}(?:\([^()]{0,100}\)|\)+)?|\)\s*)::\s*(?:int(?:eger)?|bigint|text|jsonb?|varchar|regclass|bytea|numeric|double precision)\b"),
    ("sqli", 88, "condition with IF", "=<>{", r"\bi?if\s*\(\s*\d+\s*(?:=(?!=)|[<>])|\{\s*if\s+\w+\s*\("),
    ("sqli", 88, "number written to confuse a database", ("e-308", ".e"), r"2\.225073858507201\d*e-308|(?<![\w.])\d\.e\s*[(.]"),
    ("sqli", 70, "SELECT statement", ("select",), r"\bselect\s+\*\s+from\s+\w|\bselect\b.{1,80}\bfrom\s+[\w.`]+\s+(?:where\s+\w+\s*(?:=|<|>|like\b|in\b)|group\s+by|order\s+by|limit\s+\d|union\b)"
                                                     r"|\(\s*select\s+(?:[\w.`*]+(?:\s*,\s*[\w.`*]+)*|\w+\([^()]{0,60}\))\s+from\s+\w"),
    ("sqli", 70, "SELECT with a function", ("select",), rf"\bselect\s+(?:[\w.,*]+\s*,\s*)?(?:distinct\s+)?{SQL_FUNCTION}\("),
    ("sqli", 88, "function call of a database, cut short", "(", rf"^\W{{0,3}}{SQL_FUNCTION}=?\\?\($"),
    ("sqli", 62, "function call of a database, cut short", "(", rf"^\W{{0,3}}{SQL_FUNCTION}\s?\\?\(\W{{0,3}}$"),
    ("sqli", 88, "new SELECT after a quote", ("select",), r"^['\"]\s*\)*\s*;\s*select\b"),
    ("sqli", 88, "always-true condition around a comment", ("/*",), r"\bor\s*/\*[^*]{0,60}\*/\s*(?:true\b|\d|\()"),
    ("sqli", 62, "LIKE between parentheses", ("like",), r"\)\s*like\s*\("),
    ("sqli", 62, "SQL condition around a comment", ("/*",), r"\b(?:or|and|union|select|exec)\s*/\*"),
    ("sqli", 62, "GROUP BY ... HAVING", ("having",), r"\bgroup\s+by\s+[\w`.,]{1,60}(?:\s*,\s*[\w`.]{1,60}){0,5}\s+having\b"),
    # Weak on purpose: people write 'red' or blue in white, and "wow" #vintage.
    ("sqli", 45, "SQL comment after a quote", "'\"", r"['\"]\s*\)*\s*(?:--|#|/\*)"),
    ("sqli", 45, "values glued together", "|", r"'\s*\|\|\s*'"),
    ("sqli", 45, "quote and semicolon at the end", ";", r"^[^'\"\s]{1,100}['\"]\s*;$"),
    ("sqli", 45, "new SELECT after a quote", ("select",), r"['\"]\s*\)*\s*;\s*select\b"),
    ("sqli", 45, "SQL names in backticks", "`", r"`\s*(?:as|regexp|where)\s+`|^`\s*regexp\b"),
    ("sqli", 35, "function of a database", "(", rf"\b(?:group_concat|concat_ws|char_length|ifnull|unhex|strcmp|make_set|find_in_set|json_extract|current_user|session_user|db_name)\s*\("),
    ("sqli", 35, "SQL condition after a quote", "'\"", r"['\"]\s*\)*\s*(?:or|and)\s+\w+\s+(?:glob|in|between|regexp|match|not|or|and|like|is)\b"),
    ("sqli", 50, "SELECT ... FROM", ("select",), r"\bselect\b.{1,80}\bfrom\b|\bunion\s+select\b"),

    # Scripts in pages
    ("xss", 95, "script tag", "<", r"<\s*/?\s*(?:[\w-]{1,20}:\s*)?script\b"),
    ("xss", 90, "script tag in disguise", "<«‹¼", r"<\s*s\s?c\s?r\s?i\s?p\s?t\b\s*[>/]|[«‹¼]\s*script\s*[»›¾]\s*\w+\s*\("),
    ("xss", 90, "script tag in another alphabet", ("adw-",), r"(?:^|[+ ])adw-/?\s*(?:script|img|svg|iframe)\b"),
    ("xss", 92, "event handler in markup", "<", r"<[^<>]*[\s/'\"]on[a-z]{3,20}\s*="),
    ("xss", 90, "event handler after a quote", "=", rf"['\"](?:[^<>'\"]{{0,200}}[\s/])?{EVENT}\s*="),
    ("xss", 90, "event handler that runs a script", "=", rf"\b{EVENT}\s*=\s*['\"]?\s*(?:{JS_CALL}\s*[(`]|(?:document|window|location|self|top)\s*[.\[=]|javascript:)"),
    ("xss", 88, "javascript: link", ":", r"^\s*(?:javascript\s*:\s*(?:[\w.$\[\]'\"+%-]*[(=`]|\\)|vbscript\s*:)"),
    ("xss", 88, "javascript: link in markup", "<", r"<[^<>]+(?:href|src|action|data|background)\s*=\s*['\"]?\s*(?:javascript|vbscript)\s*:"),
    ("xss", 90, "script in a style", "(:", r"\burl\s*\(\s*['\"]?\s*(?:javascript|vbscript)\b|-moz-binding\s*:|\bbehaviou?r\s*:\s*url\s*\(|\bstyle\s*=[^<>]{0,200}\bexpression\s*\("),
    ("xss", 88, "style sheet in markup", "<", r"<\s*style\b[^<]{0,200}(?:@|\bimport\b|javascript|-moz-|expression|\\)"),
    ("xss", 88, "HTML element that loads or redirects", "<", r"<\s*(?:applet\b|(?:meta|base|link|embed|object|bgsound)\s[^<]{0,200}?\b(?:http-equiv|href|src|data|type)\b\s*[/\s]*=|\??\s*import\b[^<>]{0,60}=|(?:[\w-]{0,20}:)?vmlframe\b|xi:include\b)"),
    ("xss", 88, "script in a data: address", ("data:",), r"\b(?:src|href|data)\s*=\s*['\"]?\s*data:(?!image/)|^data:(?:text/html|image/svg\+xml|application/(?:x-)?(?:javascript|php))"),
    ("xss", 65, "active HTML element", "<", r"<\s*(?:(?:iframe|svg|math|style|portal)\b(?!-)|(?:object|embed|base|form|frame(?:set)?)(?:[\s/]+[a-z-]+\s*=|[\s/]*$))"),
    ("xss", 60, "script access to the page", (".",), r"\b(?:document\s*\.\s*(?:cookie|domain|location|queryselector|createelement)|window\s*\.\s*(?:location|name|onerror))\s*(?:$|[^\w\s?])|\bdocument\s*\.\s*write(?:ln)?\s*\(|\blocalstorage\s*[.\[]|\.innerhtml\s*="),
    ("xss", 45, "script access to the page", (".",), r"\bdocument\s*\.\s*(?:cookie|domain|location)\b|\bwindow\s*\.\s*location\b"),
    ("xss", 88, "script function by its name in brackets", "[", rf"\b(?:self|window|top|parent|this|frames|globalthis)\s*(?:/\*.{{0,40}}?\*/\s*)?\[\s*(?:/\*.{{0,40}}?\*/\s*)?(?:['\"`](?:{JS_CALL}|\\|document|constructor)|/)"),
    ("xss", 90, "script function called through a template", "`", r"\.\s*(?:call|apply|map|sort|constructor|filter|find)\s*`\s*\$?\s*\{|`\s*\$\s*\{\s*(?:alert|eval|prompt|confirm)\b"),
    ("xss", 88, "script without letters", "[", r"(?:[!+]*\[\s*\]\s*[\])+!(\[ ]*){6,}|\(\s*!+\s*\[\s*\]\s*[+ ]?\s*\[\s*\]\s*\)\s*\["),
    ("xss", 88, "script call", "(", rf"^\W{{0,4}}(?:(?:window|self|top|parent)\.)?(?:{JS_CALL.replace('|fetch|function', '')}\(.{{0,200}}\)|new\s+function\s*\(.{{0,200}}|eval\(.{{1,200}})\W{{0,3}}$"),
    ("xss", 45, "script call", "(", rf"\b{JS_CALL.replace('|fetch|function', '')}\("),
    ("xss", 62, "HTML element written with gaps", "<", r"<\s?(?:[a-z] ){3,12}[a-z]\b"),
    ("xss", 30, "HTML markup", "<", r"<\s*[a-z][^<>]*>"),

    # Files of the server
    ("path_traversal", 90, "path traversal", ("..",), r"(?:\.{2,4}[\\/;]{1,2}){2,}|\.\.[\\/][^\s]{0,200}?(?:etc/|windows|\.env)|\.\.;[\\/.]|\.\\\.[;\\/]"),
    ("path_traversal", 88, "path traversal written in numbers", ("0x2e", "%c0%a"), r"0x2e[.\s]*(?:/|0x2f|0x2e)|%c0%a[ef]"),
    ("path_traversal", 88, "system file", "/\\", r"(?<!\w)/etc/(?:passwd|shadow|master\.passwd|sudoers)\b|\\windows\\(?:system32|win\.ini)|/windows/win\.ini|\bphp://(?:input|filter)"),
    ("path_traversal", 88, "system file", "/", rf"^(?:[\w-]{{1,20}}\s|file:(?://)?)?/{{1,3}}(?:[\w-]{{1,20}}/)?{SYSTEM_FILE}"),
    ("path_traversal", 88, "system path with a gap", "[?", r"/(?:etc|bin|usr|dev|proc)/[^\s\[]{0,40}\[[^\]\s]{1,20}\]|/\[[^\]\s]{1,30}\](?:tc|in|sr|ev|roc)/|/\?{2,}/\?*\w?\?+"),
    ("path_traversal", 88, "secret file", "./", r"^\S{0,100}(?:/|^)(?:\.(?:env|htpasswd|git/config|ssh/\w+|aws/\w+|docker/\w+|kube/config|npmrc|bash_history)|wp-config\.php|web-inf/\S+|id_rsa)$"),
    ("path_traversal", 88, "address of another kind", ":", r"^(?:php|phar|zip|expect|glob|compress\.(?:zlib|bzip2)|zlib|bzip2|ssh2(?:\.\w+)?|rar|ogg|jar|netdoc)://?"),
    ("path_traversal", 88, "script on a bare address", ":", r"^https?://(?:(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-f:.]+\])(?::\d+)?/\S*\.(?:php\d?|txt|jsp|asp|sh|pl)\b"),

    # Commands
    ("command_injection", 95, "JNDI lookup", ("jndi",), r"jndi\s*:\s*(?:ldaps?|rmi|dns|nis|iiop|corba|nds|https?)\b"),
    ("command_injection", 98, "JNDI lookup", "$", r"\$\{\s*(?:jndi\s*:|[jndi]{0,4}\$\{[^{}]{0,20}\})|\$\{[^{}]{0,40}\}\{?jndi:"),
    ("command_injection", 92, "shell variable for spaces", "$", r"\$\{?ifs\b"),
    ("command_injection", 90, "function hidden in a variable", "{", r"^\W{0,3}\(\s*\)\s*\{\s*(?::|_|$)"),
    ("command_injection", 88, "code in backticks inside a variable", "`", r"\$\{\s*`"),
    ("command_injection", 92, "network device of the shell", ("/dev/",), r"/dev/(?:tcp|udp)/"),
    ("command_injection", 88, "writing to a system folder", ">", r">\s*/(?:tmp|dev/shm|var|etc)/\w"),
    ("command_injection", 88, "PHP code", "<{", r"<\?\s*(?:php\b|=|(?!xml\b)(?:echo|print|system|exec|eval|passthru|include|require|\$))|<\?xml\s*:|\{/?php\}|<\?(?:$|\s+\S{0,60}[(;$])"),
    ("command_injection", 88, "PHP code in square brackets", "[", r"\[php\]\s*(?:echo|print|system|exec|eval|\$)"),
    ("command_injection", 70, "PHP code in square brackets", "[", r"\[/?php\]"),
    ("command_injection", 88, "PHP variable", "$", r"\$\s*\{?\s*['\"]?_(?:get|post|cookie|server|request|session|files|env)\b(?!\s+[a-z])|\$globals\b(?!\s+[a-z])"),
    ("command_injection", 45, "PHP variable", "$", r"\$_(?:get|post|cookie|server|request|session|files|env)\b"),
    ("command_injection", 92, "serialized PHP object", ":", r"\bo:\d+:\"[^\"]{1,200}\":\d+:\{"),
    ("command_injection", 88, "PHP setting", ("allow_url", "pend_file", "open_basedir", "disable_functions", "mbstring.", "opcache.", "unserialize_"), r"\b(?:allow_url_(?:include|fopen)|auto_(?:pre|ap)pend_file|open_basedir|disable_functions|unserialize_max_depth|(?:mbstring|opcache)\.\w+)\s*="),
    ("command_injection", 88, "call of a dangerous function", "(", rf"^\W{{0,5}}(?:return\W{{0,3}})?(?:{RISKY_WORD}\(|{RISKY}\s*\()"),
    ("command_injection", 88, "call of a dangerous function", "(", rf"\b(?:{RISKY_WORD}|shell_exec|passthru|proc_open|popen)\(\s*(?:['\"][^'\"]{{0,40}}(?:\b{PROGRAM}\b\s|/)|\$_|base64_decode|gzinflate|chr\()"),
    ("command_injection", 62, "call of a dangerous function", "(", rf"\b{RISKY}\s*\(|/{RISKY_WORD}\("),
    ("command_injection", 62, "call of a function", "(", rf"^\W{{0,5}}{HARMLESS}\s*\([^()]{{0,100}}\)?\W{{0,3}}$"),
    ("command_injection", 88, "call of a dangerous function", "(", rf"\b(?:{RISKY_WORD}|{RISKY})\s*(?:/\*.{{0,60}}?\*/|#[^(]{{0,60}})\s*\("),
    ("command_injection", 62, "code in a variable", "$", r"\$\s*\{\s*['\"@$]"),
    ("command_injection", 90, "function hidden in brackets", "([", rf"[(\[]\s*['\"]?(?:{RISKY_WORD}|{RISKY})\s*['\"]?\s*[)\]][\s)\]\[\d]{{0,12}}\("),
    ("command_injection", 88, "function hidden in a variable", "$", r"\$\{?@?\$?[a-z_][\w\[\]'\"$@.>-]{0,60}\}?(?:\s*(?:/\*.{0,40}?\*/|/{2}\w*|\[[^\[\]]{0,30}\]))*\([^()\s]{0,60}\)\W{0,3}$|\$\{\s*@"),
    ("command_injection", 88, "path of a shell", "/", r"(?<!#!)(?<!#! )/bin/(?:ba|z|da|k|c)?sh\b|\bcmd(?:\.exe)?\s*/c\b"),
    ("command_injection", 88, "template expression", "{<#", r"\{\{[^{}]{0,100}(?:\d\s*\*\s*\d|__\w{1,40}__)|[$#@*%]\{[^{}]{0,60}(?:\d\s*\*\s*\d|\bruntime\b|getclass|t\(java)|<%=?[^<>%]{1,100}%>|<#(?:list|assign|if)\b|#set\s*\(\s*\$|\{%\s*(?:import|include|extends|set)\b"),
    ("command_injection", 95, "hidden object of JavaScript", "_", r"_\$\$nd_func\$\$_|\"?then\"?\s*:\s*\"\$\w{0,4}:__proto__|\$\d+:(?:__proto__|constructor)"),
    ("command_injection", 88, "JavaScript reaching for the server", ".([_", r"\bchild_process\b|\bconstructor\s*\.\s*constructor\b|\bprocess\s*(?:\.\s*(?:mainmodule|binding|env\s*(?:[^\w\s]|$)|\[\s*['\"`]))|\brequire\s*\(\s*['\"](?:fs|vm|net|os|http)['\"]|\bconsole\s*\.\s*\w+\s*\.\s*(?:call|apply)\b"),
    ("command_injection", 88, "endless loop", "(", r"^while\s*\(\s*(?:[!+-]|true\b|1\b|this\b|new\s|string\b)[^()]{0,30}\)\s*;?$"),
    ("command_injection", 62, "JavaScript", "(", r"^while\s*\([^\s()]{0,20}(?:\s\w{1,20})?\)\s*;?$|\bconsole\s*\.\s*(?:log|info|error|debug|warn)\s*\("),
    ("command_injection", 92, "object prototype", ("__proto__",), r"^__proto__\b|\[\s*['\"]?__proto__\b|\b__proto__\s*[.\[]|['\"]__proto__['\"]\s*:"),
    ("command_injection", 92, "object prototype", ("prototype",), r"^constructor\s*[.\[]\s*prototype\s*(?:[.\[\]=]|$)|\[\s*['\"]?constructor['\"]?\s*\]\s*\[\s*['\"]?prototype"),
    ("command_injection", 92, "Java class that runs commands", (".", "transformer", "closure", "factory", "lazymap"), rf"\bjava\.(?:lang\.)?(?:runtime|processbuilder)\b|\bjavax\.script\.scriptenginemanager\b|\b{GADGET}\b|\bclass\s*\.\s*(?:module\s*\.\s*)?classloader\b|_memberaccess\b|\b(?:processbuilder|runtime)\s*(?:\(|\.\s*(?:getruntime|exec|evil))|\.\s*forname\s*\("),
    ("command_injection", 88, "name of a Java class", (".",), rf"^\s*{JAVA}\s*$"),
    ("command_injection", 62, "name of a Java class", (".",), rf"[\"'>=]\s*{JAVA}\s*[\"'<]"),
    ("command_injection", 90, "serialized Java object", ("ro0ab", "aced0005"), r"^\W{0,3}(?:ro0ab[\w+/=]{3,}|aced0005)"),
    ("command_injection", 88, "Windows loop", "%", r"\bfor\s+(?:/[dflr]\s+[^%]{0,80}|/[dflr]\s+){0,3}%{1,2}\S{0,12}\s*in\s*\("),
    ("command_injection", 88, "Windows condition", ("if ",), r"\bif\s+(?:/i\s+)?(?:not\s+)?(?:exist\s+[a-z]:\\\S|defined\s+_?\w+\s+(?:echo|set|goto)\b|cmdextversion\s|errorlevel\s\d|\"?%~?\w{1,30}%?\"?\s*(?:==|\b(?:equ|neq|lss|leq|gtr|geq)\b)"
                                                             r"|\"?!\w{1,30}!\"?\s*==|\[%\d\]|\S{1,30}\s+(?:equ|neq|lss|leq|gtr|geq)\s)|\bif\s+/i\s"),
    ("command_injection", 75, "Windows condition", ("if ", "if\""), r"\bif\s*(?:/i\s+)?(?:not\s+)?(?:exist\s+(?:[a-z]:\\\S+|\S+\.\w{2,4})\s+\S|defined\s+_?\w+\s*(?:echo|set|goto|\()|cmdextversion\s|errorlevel\s\d"
                                                                    r"|(?:\"[^\"]{0,60}\"|\[[^\]]{0,20}\]|\(?[%\w!~]{1,30}\)?)\s*(?:==|\b(?:equ|neq|lss|leq|gtr|geq)\b)\s*(?:\"[^\"]{0,60}\"|\[[^\]]{0,20}\]|\(?[%=\w!~]{1,30}\)?)\s*(?:echo\b|@echo|cmd\b|goto\b|set\b|exit\b|\(|\.{3}))"),
    ("command_injection", 88, "PowerShell", ("invoke-", "iex", "iwr", "iwmi", "-object", "downloadstring", "encodedcommand", "-enc "), r"\binvoke-(?:webrequest|expression|command|restmethod|wmimethod|mimikatz)\b|\biex\s*[(\"']|\biwr\s+-?\w|\biwmi\s+-|\bnew-object\s+(?:net|system)\.|\bdownloadstring\b|-enc(?:odedcommand)?\s+[a-z0-9+/=]{16,}"),
    ("other", 88, "LDAP filter", "(", r"\*\s*\)\s*\(\s*[|&!]?\s*\(?\s*\w{1,40}\s*=|\w\s*\)\s*\(\s*[|&!]\s*\(?\s*(?:\)|\w{1,40}\s*=)|\)\s*[!|&]\s*\(\s*\w{1,40}\s*="),
    ("other", 62, "LDAP filter", ")", r"\w\)\s*\(\s*(?:uid|cn|sn|mail|ou|dc|objectclass|userpassword|password|samaccountname)\s*[~<>]?="),

    # Requests the server should make for the attacker
    ("ssrf", 92, "address of the cloud's internal keys", ".:", r"\b169\.254\.169\.254\b|metadata\.google\.internal|\b192\.0\.0\.192\b|\b100\.100\.100\.200\b|\[?fd00:ec2::254"),
    ("ssrf", 88, "name inside a cluster", (".internal", ".local"), r"^(?:https?:(?://)?)?[\w-]+(?:\.[\w-]+)*\.(?:docker\.internal|containers\.internal|svc\.cluster\.local|compute\.internal)(?:[:/]|$)"),
    ("ssrf", 70, "link to a local file", ":", r"^(?:file|gopher|dict|ldaps?|tftp)://\S*$"),
    ("ssrf", 70, "address written as one number", ":", r"^https?://(?:\d{8,10}|0x[0-9a-f]{8})(?:[/:]|$)"),
    ("ssrf", 88, "address written to confuse a filter", ":", r"^https?:(?!//)[\\/]?\d{1,3}\.\d"),
    ("ssrf", 65, "name of this computer", (":", "/"), r"^(?:https?:(?!//))?(?:localhost\d?(?:\.localdomain\d?)?|127\.\d+\.\d+\.\d+|0\.0\.0\.0|lvh\.me|[\w.-]+\.(?:nip|sslip|xip)\.io|localtest\.me)(?::\d+)?/?$|^https?:127\."),
    ("ssrf", 45, "link into a private network", ":", r"^https?://(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|\[::1?\])"),
    ("xxe", 94, "external XML entity", "<", r"<!entity\b[^<>]{0,200}\b(?:system|public)\b"),

    # A second request or header inside a value
    ("other", 88, "second request inside a value", ("http/",), r"^\W{0,3}(?:\w{0,5}\s)?(?:get|post|head|put|delete|connect|options|trace)\s+(?:/|https?://)\S{0,200}\s+http/\d(?:\.\d)?\s*(?:$|\\|[\w-]{1,40}:)"),
    ("other", 88, "header inside a value", ":", r"^[^\s<>\"]{0,60}\s(?:set-cookie|content-length|transfer-encoding|remote-addr|x-originating-ip|x-forwarded-for)\s*:\s*\S"),
]

# Checked twice: as written, and as a shell would read it, without the quotes and backslashes that hide a name.
SHELL_TABLE = [
    ("command_injection", 90, "shell command", ";|&$<>(", rf"{AFTER}(?:\w{{1,20}}=\S{{0,40}}\s+)?(?:{SURE}\b|{TOOL}(?:\.exe)?(?:\s+[a-z]{{2,12}}){{0,2}}{ARGUMENT}|{LANGUAGE}{ARGUMENT}|{LANGUAGE}\s+-[a-z]\b"
                                                          r"|(?:cat|find|tail|head|less|more|rm|cp|mv|dd|tee|chmod|comm|fold|bridge)\s+(?:-\w{1,10}\s+)?(?:/|\.{1,2}/|~/|[\w.-]{1,60}\.(?:txt|php|sh|py|env|conf|ini|log|json|ya?ml)\b)"
                                                          r"|(?:ls|ps|time|env|set|watch|kill|tar|grep|sed)\s+--?[a-z]|ping\s+-|sleep\s+\d+\s*(?:$|[;|&])|rm\s+-|(?:fold|comm|bridge)\s+(?:-b\s+)?passwd\b)"),
    ("command_injection", 90, "output of a command", "$", rf"\$\(\s*(?:{TOOL}|{LANGUAGE}|{WORD})(?:\s[^()]{{0,200}})?\)"),
    ("command_injection", 88, "output of a command", "`", rf"`\s*(?:cat\s*<|{TOOL}\s+(?:https?:|/))[^`]{{0,200}}`|[;|&=]\s*`\s*{PROGRAM}\b[^`]{{0,200}}`"),
    ("command_injection", 88, "output of a command", "`", rf"^\W{{0,2}}`\s*(?:{SURE}|id|ls|{TOOL})\b[^`]{{0,200}}`\W{{0,2}}$"),
    ("command_injection", 45, "output of a command", "`", rf"`\s*{SURE}\b[^`]{{0,200}}`"),
    ("command_injection", 88, "output used as a file", "(", rf"[<>]\(\s*{PROGRAM}\s+\S"),
    ("command_injection", 88, "single command after a separator", ";|&", r"^\W{0,2}[;|&]{1,2}\s*(?:env|set|id|ls|pwd|ps|who|w|dir|date|df)\W{0,3}$"),
    ("command_injection", 88, "command after another", ";|&", rf"^\W{{0,2}}(?:{SURE}|\d{{1,3}}(?:\.\d{{1,3}}){{3}}|localhost)\s*(?:;|\|\|?|&&?)\s*{PROGRAM}\b"),
    ("command_injection", 88, "shell that runs a text", ("sh", "wrapper"), r"(?<![\w-])(?:ba|z|k|c|da|tc|a)?sh\S{0,6}\s+-(?:c|i)\b|-wrapper\s+(?:ba|z)?sh\b|\$shell\s+-c\b"),
    ("command_injection", 88, "language that runs a text", (" -e", " -r", " -c", " -m"), r"(?:^|[\s;|&(/])(?:perl|ruby|node|python[\d.]*|php\d*|lua)\s+(?:-(?:e|r|c)\s+['\"\w]|-m\s+(?:http\.server|simplehttpserver|pty))"),
    ("command_injection", 88, "path of a program", "/", r"[;|&`(]\s*(?:/usr(?:/local)?)?/s?bin/[\w.+-]+|^\W{0,2}(?:/usr(?:/local)?)?/s?bin/[\w.+-]+\s*(?:$|[^\w\s]|\w+\.\w)"),
    ("command_injection", 62, "path of a program", "/", r"^(?:usr/(?:local/)?)?s?bin/[\w.-]+$|^/(?:usr/(?:local/)?)?s?bin/\w"),
    ("command_injection", 88, "reading a system file", "/", rf"\b(?:cat|less|more|head|tail|nl|tac|od|strings|grep|vi|vim|nano|cp)\s+(?:-\w+\s+)?\S{{0,60}}(?:/{SYSTEM_FILE}|/var/log/\w|/root/)"),
    ("command_injection", 90, "pipe into a shell", "|", r"\|\s*(?:sudo\s+)?(?:/\S{0,20}/)?(?:ba|z|k|da)?sh\s*(?:$|[;|&\"'<)])"),
    ("command_injection", 88, "list that hides a command", "{", rf"\{{,[a-z]{{2,20}},|\{{[a-z]{{1,10}},-[a-z]{{1,4}}\}}|\{{{PROGRAM},(?:[-/][^{{}}]{{0,60}})?\}}"),
    ("command_injection", 88, "shell command", "/", rf"^\W{{0,2}}(?:{TOOL}|python[\d.]+)\s+(?:-\S{{1,20}}\s+){{0,2}}/[a-z]"),
    ("command_injection", 70, "shell command", "", rf"^\W{{0,2}}(?:{TOOL}|python[\d.]+){ARGUMENT}"),
    ("command_injection", 62, "command that starts another", "", rf"^\W{{0,2}}(?:time|nohup|env|watch|strace|exec|xargs|timeout|nice)\s+(?:-\S{{1,20}}\s+){{0,3}}(?:\d+\s+)?(?:(?:ba|z|k|da)?sh\b|{TOOL}(?:\s*$|{ARGUMENT}))"),
    ("command_injection", 62, "arithmetic of the shell", "$", r"\$\(\(\s*\d|\$\[\s*\d"),
    ("command_injection", 62, "text handed to a command", "<", r"\w\s?<<<\s?['\"\w]"),
    ("command_injection", 62, "command under a new name", ("alias",), r"\balias\s+(?:-p\s+)?[\w.+'-]{1,30}="),
    ("command_injection", 45, "folder before this one", "~", r"(?:^|[;|&(>=]\s*)~[+-]\d*\s*(?:$|[)&|;])"),
    ("command_injection", 45, "output of a command", "$<", r"\$\(\s*[a-z_]{2,20}\s*\)|<\(\s*[a-z]{2,20}\s*\)|\$\{\s*[a-z]{2,20}\s*\}$"),
    ("command_injection", 45, "command between shell characters", ";|&`", rf"[;|&`]\s*(?:id|ls|pwd|env|ps|set|{TOOL})\b\s*(?:$|[;|&`$])"),
]

UPLOAD_TABLE = [
    ("other", 88, "uploaded file that a server would run", ".", r"\.\s?(?:php\d*|phtml|phar|phps|pht|jspx?|jspf|jsw|jsv|aspx?|ashx|asmx|cer|cgi|shtml|htaccess|war)\s*(?:$|[.\s;:/\\%])"),
    ("other", 88, "uploaded file with a path", "/\\", r"\.\.[\\/]"),
    ("other", 88, "uploaded session file", ("sess_",), r"(?:^|[\\/])sess_[a-z0-9,-]{12,}"),
    ("other", 62, "uploaded settings of a server", "", r"(?:^|[\\/])(?:\.env|\.boto|[\w-]+\.env|wp-config\S*|web\.config|web\.xml|dockerfile|fish_variables\S*|settings\.php|config\.ya?ml)(?:\.\w{1,5})?\s*$"),
]


SEPARATOR = "\u241e"  # between values that are checked together


def _each(pattern):
    """The same pattern for values joined by the separator: ^ and $ are the start and the end of each of them."""
    parts, inside, at = [], False, 0
    while at < len(pattern):
        step = 2 if pattern[at] == "\\" or pattern.startswith("[^", at) and not inside else 1
        part = pattern[at:at + step]
        if part[0] in "[]":
            inside = part[0] == "["
        elif not inside:
            part = {"^": f"(?:^|(?<={SEPARATOR} ))", "$": f"(?=$| {SEPARATOR})"}.get(part, part)
        parts.append(part)
        at += step
    return "".join(parts)


def _compiled(table, joined=False):
    ready = []
    for kind, score, reason, needs, pattern in table:
        pattern = _each(pattern) if joined else pattern
        regex = re.compile(pattern, re.S)
        at_start = pattern.startswith("^") and "|^" not in pattern and "$|" not in pattern
        words, characters = (needs, None) if isinstance(needs, tuple) else ((), frozenset(needs) or None)
        ready.append((kind, score, reason, characters, words, regex.match if at_start else regex.search))
    return tuple(ready)


SIGNATURES, SHELL_SIGNATURES, UPLOAD_SIGNATURES = _compiled(TABLE), _compiled(SHELL_TABLE), _compiled(UPLOAD_TABLE)
JOINED_SIGNATURES, JOINED_SHELL_SIGNATURES = _compiled(TABLE, joined=True), _compiled(SHELL_TABLE, joined=True)
TABLES = {"all": SIGNATURES, "shell": SHELL_SIGNATURES, "upload": UPLOAD_SIGNATURES, "joined": JOINED_SIGNATURES, "joined shell": JOINED_SHELL_SIGNATURES}
SPECIAL = frozenset().union(*(characters or () for table in TABLES.values() for _, _, _, characters, _, _ in table))
WORDS = re.compile("|".join(sorted({re.escape(word) for table in TABLES.values() for *_, words, _ in table for word in words})))


@lru_cache(4096)
def fitting(table, present, has_words):
    """The signatures that can match a text with these special characters. Ordinary texts need very few of them."""
    return [(kind, score, reason, words, search) for kind, score, reason, characters, words, search in TABLES[table]
            if (not characters or characters & present) and (not words or has_words)]

# --- pages nobody asks for by accident ----------------------------------------------------
PROBE = re.compile(r"^/(?:\.env|\.git|\.aws|wp-(?!content/|includes/|json(?:/|$))|phpmyadmin|@fs/|@id/|\.(?!well-known(?:/|$))[a-z]|(?:admin(?:istrator)?|backup|config|server-status|actuator|console|debug|id_rsa)(?=[/.]|$))"
                   r"|\.(?:log|bak|old|swp|orig|sql)$", re.I)
# No page links here and nobody types these by accident, unlike /admin.
SECRET_FILE = re.compile(
    r"^/(?:\.env(?:\.|$)|\.git/|\.svn/|\.aws/|(?:\.ssh/)?id_rsa|(?:backup|dump|database|db)[\w.-]*\.(?:sql|zip|gz|tgz|tar|bak)$|\.[\w-]*ignore$|wp-content/[\w-]+\.log$)"
    r"|/\.(?!well-known/)[\w-]+/(?:[\w.-]+/)*[\w.-]+\.(?:json|ya?ml|env|toml|ini|conf|cfg|md|sqlite|db|log|txt|key|pem|\w+chat\w*|aider)$|^/\.[\w-]+/chat\.\w+$"
    r"|/web-inf/|/(?:proc|sys)/(?:self|version|cpuinfo|meminfo|interrupts|mounts|class|kernel|devices)\b|/etc/(?:passwd|shadow|hosts)\b", re.I)
SCANNER = re.compile(r"sqlmap|sqlninja|nikto|nuclei|dirbuster|gobuster|feroxbuster|wpscan|joomscan|masscan|zgrab|hydra|ffuf|wfuzz|arachni|nessus|openvas|acunetix|netsparker|havij|\bbfac\b"
                     r"|w3af|commix|whatweb|jaeles|zmeu|morfeus|\bburp", re.I)
