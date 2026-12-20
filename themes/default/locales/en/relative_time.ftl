## AnvilID page catalog: English (en), relative times (plan 09.3-14).
## Computed on the server (ui/format.rs `ago`); the absolute UTC time is shown next to them.

time-just_now = just now
# $count: whole minutes, 1 to 59.
time-minutes_ago = { $count ->
        [one] 1 minute ago
       *[other] { $count } minutes ago
    }
# $count: whole hours, 1 to 23.
time-hours_ago = { $count ->
        [one] 1 hour ago
       *[other] { $count } hours ago
    }
# $count: whole days, 1 to 6.
time-days_ago = { $count ->
        [one] yesterday
       *[other] { $count } days ago
    }
