defmodule Shop.Invoices do
  def get!(user_id, id) do
    Repo.get_by(Invoice, id: id, user_id: user_id)
  end
end
