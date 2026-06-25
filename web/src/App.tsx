import { useToken } from './auth';
import Login from './pages/Login';
import Layout from './Layout';

export default function App() {
  const { token } = useToken();
  return token ? <Layout /> : <Login />;
}
