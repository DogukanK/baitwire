# One line per scan, from its access log ($a) and its alerts ($al).
def at: sub("\\.[0-9]+"; "") | sub("[+-][0-9][0-9]:[0-9][0-9]$"; "Z") | fromdate;
($al | map(select(.signal == "trap_hit"))) as $hits |
{
  app: $app, scanner: $scanner, requests: ($a | length), seconds: $took, cut_off: ($took >= $limit),
  traps_read: ($hits | map(.decoy) | unique),
  alerts: ($al | length),
  confirmed: ($al | any(.level == "confirmed")),
  requests_before_first: (if $hits == [] then null else $hits[0].ts as $t | [$a[] | select(.ts < $t)] | length end),
  seconds_to_first: (if $hits == [] then null else ($hits[0].ts | at) - ($a[0].ts | at) end)
}
