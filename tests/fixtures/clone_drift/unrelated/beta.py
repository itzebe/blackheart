def compute_fee(notional, rate_bps, days):
    yearly = notional * rate_bps
    pro_rata = yearly * days
    return pro_rata // 36500
