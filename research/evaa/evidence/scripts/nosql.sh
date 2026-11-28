t(){ printf "%-72s " "$1"; curl -sS -m 20 -o r.txt -w "%{http_code} " "https://api.evaa.space$1"; head -c 150 r.txt | tr '\n' ' '; echo; }
t "/query/leaderboard/mining/address_info?wallet_address=EQBLnk5fDPZB-bmiUcXLVQ9dgynYua_hm1K-nhPpLrt4F5BB"
t "/query/leaderboard/mining/address_info?wallet_address%5B%24ne%5D=1"
t "/query/leaderboard/address_info?wallet_address%5B%24ne%5D=1"
t "/query/leaderboard?limit=2"
t "/query/leaderboard?limit=2&offset=0"
t "/query/rewards/EQBLnk5fDPZB-bmiUcXLVQ9dgynYua_hm1K-nhPpLrt4F5BB"
t "/query/distributions/EQBLnk5fDPZB-bmiUcXLVQ9dgynYua_hm1K-nhPpLrt4F5BB"
