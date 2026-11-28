M=EQDM_gdrntBg4fy5Rg9DgDF0AUu3FYoqxHEOsHNIC4_DTDuC
T=EQBLnk5fDPZB-bmiUcXLVQ9dgynYua_hm1K-nhPpLrt4F5BB
ID=0:1a4219fe5e60d63af2a3cc7dce6fec69b45c6b5718497a6148e7c232ac87bd8a
p(){ printf "%-42s " "$1"; curl -sS -m 25 -o r.txt -w "%{http_code} " -X POST https://rewards.evaa.space/signcell -H 'Content-Type: application/json' -d "$2"; head -c 160 r.txt | tr '\n' ' '; echo; }
p "address=master" "{\"rewardAddress\":\"$M\",\"address\":\"$M\",\"assetId\":\"$ID\"}"
p "address=A + amount field" "{\"rewardAddress\":\"$M\",\"address\":\"$T\",\"assetId\":\"$ID\",\"amount\":\"999999999999\"}"
p "address=A + extra junk field" "{\"rewardAddress\":\"$M\",\"address\":\"$T\",\"assetId\":\"$ID\",\"zzz\":1}"
p "assetId=TON string" "{\"rewardAddress\":\"$M\",\"address\":\"$T\",\"assetId\":\"TON\"}"
