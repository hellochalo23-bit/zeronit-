try:
    sel_categ = consolidate_categs[int(option) - 1]
except (ValueError, IndexError):
    sel_categ = option
