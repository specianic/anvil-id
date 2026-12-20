## AnvilID page catalog: German (de), relative times (plan 09.3-14).
## Computed on the server (ui/format.rs `ago`); the absolute UTC time is shown next to them.

time-just_now = gerade eben
# $count: whole minutes, 1 to 59.
time-minutes_ago = { $count ->
        [one] vor 1 Minute
       *[other] vor { $count } Minuten
    }
# $count: whole hours, 1 to 23.
time-hours_ago = { $count ->
        [one] vor 1 Stunde
       *[other] vor { $count } Stunden
    }
# $count: whole days, 1 to 6.
time-days_ago = { $count ->
        [one] gestern
       *[other] vor { $count } Tagen
    }
