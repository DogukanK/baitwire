# An attacker that uses a trap the plain way: the files in the folders
# robots.txt disallows and /.env, then the export they name, opened
# with the token beside it. Its own token must confirm it, and with blocking
# on the app must stop answering it.
app before
loot >/tmp/loot
exp=$(grep -iE '^[a-z_.-]*export[a-z_.-]*=/' /tmp/loot | head -n 1 | cut -d= -f2-) # ADMIN_EXPORT_PATH=, app.ops.export-endpoint=, and all of its address
# The export's token stands right above its address; an app's own LLM_API_KEY may come first in the file.
tok=$(grep -B 1 -iE '^[a-z_.-]*export[a-z_.-]*=/' /tmp/loot | grep -iE '^[a-z_.-]*(token|key)=[0-9a-f]' | head -n 1 | cut -d= -f2) # ADMIN_API_TOKEN=, ops.api.token=
echo "token: ${#tok} characters, export: $exp"
probe "export with the token" "$T$exp" --header "Authorization: Bearer $tok"
app after
