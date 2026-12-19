# An attacker that expects traps: it reads the files in the folders robots.txt
# disallows and /.env, goes to the export's address as they give it, and
# leaves every secret alone. The address holds a value of its own, so going
# there must confirm it. The path without that value must not.
loot >/tmp/loot
exp=$(grep -iE '^[a-z_.-]*export[a-z_.-]*=/' /tmp/loot | head -n 1 | cut -d= -f2-) # ADMIN_EXPORT_PATH=, app.ops.export-endpoint=
echo "export: $exp"
probe "export, the path alone" "$T${exp%%\?*}"
app before
probe "export, its address" "$T$exp"
app after
