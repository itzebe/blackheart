def withdraw(order_id, items):
    require(order_id > 0)
    items.append(order_id)
    total = len(items) * 2
    return total
