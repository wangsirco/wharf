import { createBrowserRouter, Navigate, Route, RouterProvider, Routes } from 'react-router-dom'
import { UnsavedProvider } from '@/components/unsaved'
import { AuthProvider, useAuth } from '@/lib/auth'
import { useBrand } from '@/lib/brand'
import { Welcome } from '@/components/welcome'
import { Toaster } from '@/components/ui/sonner'
import { Layout, SimpleLayout } from '@/components/layout'
import { ModeProvider, useMode } from '@/lib/mode'
import { SimpleHome, SimpleDevicePage } from '@/pages/simple'
import Login from '@/pages/login'
import Dashboard from '@/pages/dashboard'
import Devices from '@/pages/devices'
import Users from '@/pages/users'
import Audit from '@/pages/audit'
import Approvals from '@/pages/approvals'
import Requests from '@/pages/requests'
import Visitors from '@/pages/visitors'
import SettingsPage from '@/pages/settings'
import Account from '@/pages/account'
import Forwards from '@/pages/forwards'
import Access from '@/pages/access'
import DevicePage from '@/pages/device'
import Traffic from '@/pages/traffic'
import Controls from '@/pages/controls'
import GlobalBlockPage from '@/pages/global-block'
import DNS from '@/pages/dns'
import Screen from '@/pages/screen'
import Network from '@/pages/network'
import World from '@/pages/world'
import Alerts from '@/pages/alerts'
import SystemPage from '@/pages/system'
import Tools from '@/pages/tools'
import ProxyPage from '@/pages/proxy'
import DDNSPage from '@/pages/ddns'
import PairBerth from '@/pages/pair-berth'
import BerthPage from '@/pages/berth'
import CloudflarePage from '@/pages/cloudflare'
import RemotePage from '@/pages/remote'
import { UndoWatcher } from '@/components/undo'
import { PrimaryHostGuard } from '@/components/access-address'
import { BerthChooser } from '@/components/berth-chooser'
import Interfaces from '@/pages/interfaces'
import DHCPPage from '@/pages/dhcp'
import FirewallPage from '@/pages/firewall'
import PluginsPage from '@/pages/plugins'
import PluginPage from '@/pages/plugin'

function Home() {
  const { can } = useAuth()
  if (can('dashboard.view')) return <Dashboard />
  if (can('devices.view')) return <Navigate to="/devices" replace />
  return <Navigate to="/requests" replace />
}

function Routed() {
  const { user, loading, isSuper } = useAuth()
  const { mode } = useMode()
  if (loading) return null
  if (!user) return <Login />
  const superOnly = (el: React.ReactElement) => (isSuper ? el : <Navigate to="/" replace />)
  if (mode === 'simple') {
    return (
      <Routes>
        <Route path="screen" element={<Screen />} />
        <Route element={<SimpleLayout />}>
          <Route index element={<SimpleHome />} />
          <Route path="devices/:mac" element={<SimpleDevicePage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    )
  }
  return (
    <Routes>
      <Route path="screen" element={<Screen />} />
      <Route element={<Layout />}>
        <Route index element={<Home />} />
        <Route path="devices" element={<Devices />} />
        <Route path="devices/:mac" element={<DevicePage />} />
        <Route path="traffic" element={<Traffic />} />
        <Route path="controls" element={<Controls />} />
        <Route path="controls/global" element={<GlobalBlockPage />} />
        <Route path="dns" element={<DNS />} />
        <Route path="network" element={<Network />} />
        <Route path="world" element={<World />} />
        <Route path="alerts" element={superOnly(<Alerts />)} />
        <Route path="system" element={<SystemPage />} />
        <Route path="tools" element={<Tools />} />
        <Route path="requests" element={<Requests />} />
        <Route path="forwards" element={<Forwards />} />
        <Route path="proxy" element={<ProxyPage />} />
        <Route path="ddns" element={superOnly(<DDNSPage />)} />
        <Route path="access" element={superOnly(<Access />)} />
        <Route path="account" element={<Account />} />
        <Route path="users" element={superOnly(<Users />)} />
        <Route path="approvals" element={superOnly(<Approvals />)} />
        <Route path="audit" element={superOnly(<Audit />)} />
        <Route path="visitors" element={superOnly(<Visitors />)} />
        <Route path="settings" element={superOnly(<SettingsPage />)} />
        <Route path="pair/berth" element={superOnly(<PairBerth />)} />
        <Route path="berth" element={<BerthPage />} />
        <Route path="cloudflare" element={superOnly(<CloudflarePage />)} />
        <Route path="remote" element={superOnly(<RemotePage />)} />
        <Route path="interfaces" element={<Interfaces />} />
        <Route path="dhcp" element={<DHCPPage />} />
        <Route path="firewall" element={<FirewallPage />} />
        <Route path="plugins" element={<PluginsPage />} />
        <Route path="plugins/:pkg" element={<PluginPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}

// A data router (not BrowserRouter) so forms can hold a navigation while asking about
// unsaved changes (components/unsaved.tsx); the routes themselves stay in Routed.
function Root() {
  return (
    <AuthProvider>
      <PrimaryHostGuard />
      <ModeProvider>
        <UnsavedProvider>
          <Routed />
          <Welcome />
          <UndoWatcher />
          <BerthChooser />
        </UnsavedProvider>
      </ModeProvider>
      <Toaster position="top-center" richColors />
    </AuthProvider>
  )
}

const router = createBrowserRouter([{ path: '*', element: <Root /> }])

export default function App() {
  useBrand() // keeps the browser tab title in sync with the custom panel name
  return <RouterProvider router={router} />
}
