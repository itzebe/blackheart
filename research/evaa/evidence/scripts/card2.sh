A=EQBLnk5fDPZB-bmiUcXLVQ9dgynYua_hm1K-nhPpLrt4F5BB
t(){ printf "%-70s " "$1"; curl -sS -m 25 -o r.txt -w "%{http_code} " -X POST https://api.evaa.space/query/user/card -H 'Content-Type: application/json' -H "Authorization: Bearer $TOK" -d "$2"; head -c 200 r.txt | tr '\n' ' '; echo; }
