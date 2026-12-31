try:
    sel_categ = consolidate_categs[int(option) - 1]
except (ValueError or IndexError):
    sel_categ = option
