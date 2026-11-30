import axios from 'axios';
import { apiClient } from './apiClient';
import { HealthResponse, PlatformInfo } from '../types';

export { apiClient };

export const fetchHealth = async (): Promise<HealthResponse> => {
  const response = await apiClient.get<HealthResponse>('/health');
  return response.data;
};

export const fetchRootInfo = async (): Promise<PlatformInfo> => {
  // Call backend root '/' directly
  const response = await axios.get<PlatformInfo>('/');
  return response.data;
};
