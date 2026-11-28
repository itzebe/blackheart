A=EQBLnk5fDPZB-bmiUcXLVQ9dgynYua_hm1K-nhPpLrt4F5BB
t(){ printf "%-60s " "$1"; curl -sS -m 20 -o r.txt -w "%{http_code} " "https://api.evaa.space$1"; head -c 130 r.txt | tr '\n' ' '; echo; }
t "/query/historical/get?from=1&to=2&asset=ton&pool=lp"
t "/query/historical/get?from=1&to=2&asset=ton%27&pool=lp"
t "/query/historical/get?from=1&to=2&asset=ton&pool=lp%27"
t "/query/historical/price?asset=ton"
t "/query/historical/price?asset=ton%27"
t "/query/historical/price/average?pool=main&interval=1d"
t "/query/historical/price/average?pool=main%27&interval=1d"
t "/query/user/pnl?user_address=$A&pool=main"
t "/query/user/pnl?user_address=$A&pool=main%27"
