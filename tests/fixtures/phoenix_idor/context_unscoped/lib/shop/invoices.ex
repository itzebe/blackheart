defmodule Shop.Invoices do
  def get_any!(id) do
    Repo.get(Invoice, id)
  end
end
