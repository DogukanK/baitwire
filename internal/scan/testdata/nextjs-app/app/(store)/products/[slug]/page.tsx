import { prices } from '@/lib/prices'

export default async function Product({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params
  return <p>{await prices(slug, process.env.PRICING_API_TOKEN)}</p>
}
