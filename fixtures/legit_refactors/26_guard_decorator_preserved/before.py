from auth.decorators import login_required, rate_limit


@login_required
@rate_limit(per_minute=30)
def export_ledger(request):
    rows = request.user.ledger_rows()
    return list(rows)
