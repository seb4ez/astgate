from auth.decorators import login_required


@login_required
def export_ledger(request):
    return request.user.ledger_rows()
